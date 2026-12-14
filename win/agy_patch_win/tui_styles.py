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
    MARK_KEYS,
    PatchError,
    _GLYPH_BLOB,
    _IMAGE_BASE,
    _REX_W,
    _S14_STORE,
    _S14_STUB,
    _S14_STUB_DELTA,
    _S14_STUB_FO,
    _S14_STUB_RVA,
    _S16_LEA,
    _S16_STUB,
    _S16_STUB_DELTA,
    _S16_STUB_FO,
    _s16_stub,
    _section_slot_fo,
    _S22_CHEVRON,
    _S22_MARKER,
    _S24_CODE,
    _S24_DELTA,
    _S24_MAGIC,
    _X64Block,
    _ensure_leaf_section,
    _find_exec_cave,
    _find_indexed_color_type,
    _find_or_create_cave,
    _infer_circle_rvas,
    find_dead_data_slot,
)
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

    mc_pat = bytes.fromhex("488bb424b8000000483932")  # mov rsi,[rsp+0xb8]; cmp [rdx],rsi
    mc_hits = []
    pos = mc_lo
    while True:
        k = data.find(mc_pat, pos, mc_hi)
        if k < 0:
            break
        tail = data[k + len(mc_pat):k + len(mc_pat) + 2]
        if tail[:1] == b"\x75" or tail == b"\x0f\x85":  # jne rel8 / jne rel32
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
    _mc_stock = bytes(data[mc_fo:mc_fo + len(mc_pat)]) == mc_pat
    if _mc_stock:
        # jne 可能是 rel8(2B) 或 rel32(6B): 块长 / 续跑点 / 失败出口都按实际编码推导
        _jt = mc_fo + len(mc_pat)
        if data[_jt] == 0x75:
            mc_jlen = 2
            mc_bail_va = va(_jt + 2) + struct.unpack_from("<b", data, _jt + 1)[0]
        else:
            mc_jlen = 6
            mc_bail_va = va(_jt + 6) + struct.unpack_from("<i", data, _jt + 2)[0]
        mc_block_len = len(mc_pat) + mc_jlen
        mc_stock = bytes(data[mc_fo:mc_fo + mc_block_len])
        _bf = pe_backend.rva_to_file_off(secs, mc_bail_va - IB)
        if _bf is None or bytes(data[_bf:_bf + 2]) != b"\xc9\xc3":
            raise PatchError(f"[site58] markdownCache.render bail 目标异常: {hex(mc_bail_va)}")
    else:
        # 已补丁: 块长 = jmp(5) + 尾部 NOP; leaf 直接回放现有字节(见下面 cave 组装)
        _n = 0
        while data[mc_fo + 5 + _n] == 0x90:
            _n += 1
        mc_block_len = 5 + _n
        mc_stock = b""
        mc_bail_va = 0
    mc_cont_va = va(mc_fo + mc_block_len)
    if not _mc_stock:
        mc_bail_va = mc_cont_va   # 占位(同地址, 保证 jmp32 可编码); 实际 leaf 走回放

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
    cur += mc_stock[:8]                         # mov rsi,[rsp+0xb8] (沿用本版本栈槽)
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
    if not _mc_stock:
        # 已补丁: leaf 长度不变, 直接回放现有字节(其中 bail 常量是对的)
        cave = bytes(data[cave_fo:cave_fo + len(cave)])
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
         mc_fo, jmp_patch(mc_fo, mc_block_len, leaf_mc_va, mc_stock)),
    ]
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
    # v1.5.21: 落点偏移(+2B)与目标寄存器(rcx->rax)都漂了 -> 按内容找, 并按实际 dest 编码 movups
    s12_old = bytes.fromhex("440f107220440f117120")     # movups xmm6,[rdx+0x20]; movups [rcx+0x20],xmm6
    s12_new = bytes.fromhex("440f107220440f117020")     # 同上, dest = [rax+0x20]
    s12_hits = [k for k in range(rs + 0x480, min(rs_end - 10, rs + 0x560))
                if bytes(data[k:k + 10]) in (s12_old, s12_new)]
    if len(s12_hits) != 1:
        # 已补丁形态: pxor xmm1,xmm1 ; movups [dest+0x20],xmm1 ; 2×nop (modrm 在 +6)
        pat12 = [k for k in range(rs + 0x480, min(rs_end - 10, rs + 0x560))
                 if bytes(data[k:k + 4]) == bytes.fromhex("660fefc9")
                 and bytes(data[k + 4:k + 6]) == bytes.fromhex("0f11")
                 and data[k + 7] == 0x20 and bytes(data[k + 8:k + 10]) == b"\x90\x90"]
        if len(pat12) != 1:
            raise PatchError(f"[palette] palette_accent_nil_12 落点命中 {len(s12_hits)} 处, "
                             f"已补丁形态 {len(pat12)} 处")
        s12_hits = pat12
    s12_at = s12_hits[0]
    # stock: 第二条 movups 的 modrm 在 +8; 已补丁: 在 +6
    s12_dest_modrm = (data[s12_at + 6]
                      if bytes(data[s12_at:s12_at + 4]) == bytes.fromhex("660fefc9")
                      else data[s12_at + 8])
    s12_patch = (bytes.fromhex("660fefc9")
                 + bytes([0x0F, 0x11, s12_dest_modrm, 0x20]) + b"\x90\x90")
    pair("palette_accent_nil_12", s12_at - rs, 10, bytes(data[s12_at:s12_at + 10]).hex(),
         s12_patch,
         "#12: palette[+0x20](Spinner shimmer / TUI Selector) 拷贝时写零 => nil(Primary Fg)")

    # ---- #13/#19/#20 -------------------------------------------------------
    # 不再写死函数内偏移: 先枚举 resolveStyles 里所有「样式色块」, 再按 palette 槽位
    # 的相对顺序挑。x64 每个样式块都是同一形状(8B 步长与 v1.5.20 一致, 只是基址漂了):
    #   +0x00 mov  rcx,[rsp+BASE+0x10k]     (iface 类型)
    #   +0x08 test rcx,rcx
    #   +0x0B je   +4                       (nil => 跳过 set)
    #   +0x0D mov  rcx,[rcx+8]              (itab -> 具体类型)
    #   +0x11 mov  rdi,[rsp+BASE+0x10k+8]   (iface 数据)
    #   +0x19 lea  rax,[rsp+..] / +0x20 mov ebx,0x400 / +0x26 call style.set
    # 上游(macOS tui_styles.py)同样是「UserPrompt 之后第一个 ToolName, ToolName 之后
    # 第一个 ToolArgs」的相对顺序; 这里换算成字节窗口等价实现。
    blocks: list[tuple[int, int]] = []          # (函数内偏移, palette 槽位绝对 disp)
    k = rs
    while k < rs_end - 24:
        if (data[k : k + 4] == b"\x48\x8b\x8c\x24"
                and data[k + 8 : k + 11] == b"\x48\x85\xc9"
                and data[k + 13 : k + 17] == b"\x48\x8b\x49\x08"
                and data[k + 17 : k + 21] == b"\x48\x8b\xbc\x24"):
            slot = struct.unpack_from("<i", data, k + 4)[0]
            dat = struct.unpack_from("<i", data, k + 21)[0]
            if dat == slot + 8:
                blocks.append((k - rs, slot))
        k += 1
    if not blocks:
        raise PatchError("[palette] resolveStyles 里找不到任何样式色块")
    pal_base = min(slot for _, slot in blocks)

    # #13: UserPrompt = palette[+0x40] 的第一处加载(拷贝循环之后的第一个)
    up_hits = [o for o, slot in blocks if slot == pal_base + 0x40]
    if not up_hits:
        raise PatchError(f"[palette] 找不到 UserPrompt 色块(slot 0x{pal_base + 0x40:x})")
    up_off = up_hits[0]
    if bytes(data[rs + up_off + 0x26 : rs + up_off + 0x27]) != b"\xe8":
        raise PatchError(f"[palette] UserPrompt 块的 call 不在 +0x26: "
                         f"{bytes(data[rs + up_off : rs + up_off + 0x2B]).hex()}")
    pair("user_prompt_fg_nil_13", up_off + 0x0B, 2, "7404",
         b"\xeb\x1e",
         "#13: UserPrompt 前景不设色(nil => Primary Fg), 背景仍由 #21 负责")

    # #19: ToolName = UserPrompt 之后(窗口 +0x180 内)第一个 palette[+0xD0];
    #      已补丁形态读的是 palette[+0x10], 同样接受 => 幂等
    s19_hits = [
        o for o, slot in blocks
        if slot in (pal_base + 0xD0, pal_base + 0x10) and up_off < o <= up_off + 0x180
    ]
    if not s19_hits:
        raise PatchError("[palette] 找不到 ToolName 色块")
    s19_off = s19_hits[0]
    pair("tool_name_color_19_typ", s19_off, 8,
         (b"\x48\x8b\x8c\x24" + struct.pack("<i", pal_base + 0xD0)).hex(),
         b"\x48\x8b\x8c\x24" + struct.pack("<i", pal_base + 0x10),
         "#19: ToolName 颜色类型槽 +0xD0 -> +0x10(无色 Bold)")
    pair("tool_name_color_19_dat", s19_off + 0x11, 8,
         (b"\x48\x8b\xbc\x24" + struct.pack("<i", pal_base + 0xD8)).hex(),
         b"\x48\x8b\xbc\x24" + struct.pack("<i", pal_base + 0x18),
         "#19: ToolName 颜色数据槽 +0xD0 -> +0x10")

    # #20: ToolArgs = ToolName 之后(窗口 +0x80..+0x180)第一个 palette[+0x120]
    win_lo = rs + s19_off + 0x80
    win_hi = rs + s19_off + 0x180
    s20_off = None
    for o, slot in blocks:
        if win_lo <= rs + o <= win_hi and slot == pal_base + 0x120:
            s20_off = o
            break
    if s20_off is None:
        # 已补丁: 类型装载已换成 `lea rcx,[bool]; nop`, 块形状不再成立 -> 认补丁后签名
        pos = win_lo
        while pos < win_hi - 20:
            i = data.find(b"\x48\x8d\x0d", pos, win_hi - 20)
            if i < 0:
                break
            if (data[i + 7] == 0x90
                    and data[i + 8 : i + 11] == b"\x48\x85\xc9"
                    and data[i + 11 : i + 13] == b"\x74\x04"
                    and data[i + 13 : i + 17] == b"\x90" * 4
                    and data[i + 17 : i + 20] == b"\x48\x8d\x3d"):
                s20_off = i - rs
                break
            pos = i + 1
    if s20_off is None:
        raise PatchError("[palette] 找不到 ToolArgs 色块")

    # 借用 Bold 那套 bool 类型与 true 指针(原生 Faint)
    bold = data.find(bytes.fromhex("bb01000000488d0d"), rs, rs_end)
    if bold < 0:
        raise PatchError("[palette] 找不到 Bold 的 bool 类型装载块")
    bool_at = bold + 5
    if data[bool_at : bool_at + 3] != b"\x48\x8d\x0d":
        raise PatchError("[palette] bool 类型 lea 形态不符")
    bool_rva = rva(bool_at) + 7 + struct.unpack_from("<i", data, bool_at + 3)[0]
    true_at = bold + 12
    if data[true_at : true_at + 3] != b"\x48\x8d\x3d":
        raise PatchError("[palette] true 指针 lea 形态不符")
    true_rva = rva(true_at) + 7 + struct.unpack_from("<i", data, true_at + 3)[0]
    true_fo = pe_backend.rva_to_file_off(secs, true_rva)
    if true_fo is None or data[true_fo : true_fo + 1] != b"\x01":
        raise PatchError("[palette] true 指针不是 1")

    s20_fo = rs + s20_off
    lea_bool = b"\x48\x8d\x0d" + struct.pack("<i", bool_rva - (rva(s20_fo) + 7))
    lea_true = b"\x48\x8d\x3d" + struct.pack("<i", true_rva - (rva(s20_fo + 0x11) + 7))
    pair("tool_args_faint_20_typ", s20_off, 8,
         (b"\x48\x8b\x8c\x24" + struct.pack("<i", pal_base + 0x120)).hex(),
         lea_bool + b"\x90",
         "#20: ToolArgs 的颜色类型 -> bool 类型(Faint)")
    pair("tool_args_faint_20_deref", s20_off + 0x0D, 4, "488b4908", b"\x90" * 4,
         "#20: 去掉 iface->itab 的 `[rcx+8]` 取具体类型(bool 类型直接用)")
    pair("tool_args_faint_20_dat", s20_off + 0x11, 8,
         (b"\x48\x8b\xbc\x24" + struct.pack("<i", pal_base + 0x128)).hex(),
         lea_true + b"\x90",
         "#20: ToolArgs 的颜色数据 -> true")
    pair("tool_args_faint_20_key", s20_off + 0x21, 5, "bb00040000", b"\xbb\x20\x00\x00\x00",
         "#20: ToolArgs 的 key 0x400(fg) -> 0x20(faint; 与上游 fold_lipgloss_copy_x5_x4(0x20) 一致)")

    return out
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
def _s16_args_disp(data: bytes, call_fo: int, f0: int) -> int:
    """从已补丁的调用点反推「串头」栈位移。

    input=PE 字节, 调用点 fo, 函数起点 fo;
    output=桩应返回的位移(相对 call 之后的 rsp, 等于 stock lea 的 disp + 8);
    预期=每个分支前面都有 `mov qword [rsp+disp],1`(把长度 1 写进串长度槽),
          该槽 = 串头 + 8, 故它自身就是桩需要的位移; 找不到则报错(不猜)。
    为什么需要: lea 的 disp 已被 call 覆盖, 只能从没被动过的长度槽反推(v1.5.30 = 0x11888)。
    """
    lo = max(f0, call_fo - 0x80)
    pos = call_fo
    while pos > lo:
        k = data.rfind(b"\x48\xc7\x84\x24", lo, pos)
        if k < 0:
            break
        disp, imm = struct.unpack_from("<iI", data, k + 4)
        if imm == 1 and 0 < disp < 0x20000:
            return disp
        pos = k
    raise PatchError(f"#16 @{hex(call_fo)} 前找不到串长度槽, 无法反推栈位移")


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

    # 段内偏移 -> 动态 FO(v1.5.19+ malloc_h 段整体位移, 写死绝对 FO 会落到别的指令上)。
    stub_fo = _section_slot_fo(data, "malloc_h", _S16_STUB_DELTA)
    stub_rva = pe_backend.file_off_to_rva(secs, stub_fo)
    if stub_rva is None:
        raise PatchError("#16 stub 位置不在任何段内")

    # 三个分支各一条 `lea rax,[rsp+disp32]`(8B); 栈偏移随版本变, 按指令形态扫而不是写死字节。
    # 已补丁形态是 call(5B)+3×nop, 目标固定为 stub。
    # 桩里的串头位移必须与当前版本一致: v1.5.18=0x115e0, v1.5.30=0x11880, 写死会返回野指针。
    sites: list[tuple[int, int]] = []          # (站点 fo, 桩应返回的位移[相对 call 之后的 rsp])
    k = f0
    while k < f1 - 8:
        if data[k : k + 4] == b"\x48\x8d\x84\x24":
            sites.append((k, struct.unpack_from("<i", data, k + 4)[0] + 8))
            k += 8
        else:
            k += 1
    pos = f0
    while pos < f1 - 5:
        k = data.find(b"\xe8", pos, f1)
        if k < 0:
            break
        rel = struct.unpack_from("<i", data, k + 1)[0]
        tgt_rva = pe_backend.file_off_to_rva(secs, k) + 5 + rel
        if tgt_rva == stub_rva:
            # 已补丁形态: lea 的位移已被 call 覆盖, 从「串长度槽」`mov qword [rsp+len],1` 反推。
            sites.append((k, _s16_args_disp(data, k, f0)))
        pos = k + 1
    if len(sites) != 3:
        raise PatchError(f"#16 lea 命中 {len(sites)} 处(期望3): {[hex(h) for h, _ in sites]}")
    disps = {d for _, d in sites}
    if len(disps) != 1:
        raise PatchError(f"#16 三条分支串头位移不一致 {sorted(map(hex, disps))}, 需分桩")
    stub = _s16_stub(disps.pop())
    patched = {}
    for k, _disp in sites:
        call_rva = pe_backend.file_off_to_rva(secs, k)
        rel = stub_rva - (call_rva + 5)
        patched[k] = b"\xe8" + struct.pack("<i", rel) + b"\x90" * 3

    cur_stub = bytes(data[stub_fo : stub_fo + len(stub)])
    if cur_stub not in (stub, _S16_STUB, b"\xcc" * len(stub)):
        raise PatchError(f"#16 stub 位置被占用@{hex(stub_fo)}: {cur_stub.hex()}")

    return [
        ({"id": "prompt_chevron_faint_stub_16", "domain": "tui-styles",
          "note": "#16 PromptChevron Faint 桩: props/attrs |= 0x20 + 取串头(21B, malloc_h 空洞)"},
         stub_fo, stub),
    ] + [
        ({"id": f"prompt_chevron_faint_call16_{i + 1}", "domain": "tui-styles",
          "note": "#16 promptChevron 渲染分支: lea 串头 -> call stub(接收者加 Faint)"},
         k, patched[k])
        for i, k in enumerate(k for k, _ in sites)
    ]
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

    # 段内偏移 -> 动态 FO/RVA(v1.5.19+ google_i 段整体位移)。
    stub_fo = _section_slot_fo(data, "google_i", _S14_STUB_DELTA)
    stub_rva = pe_backend.file_off_to_rva(secs, stub_fo)
    if stub_rva is None:
        raise PatchError("#14 stub rva 不可解析")

    red_fo = f0 + 0x1D
    cur = bytes(data[red_fo : red_fo + 8])
    site_rva = pe_backend.file_off_to_rva(secs, red_fo)
    patched = b"\xe8" + struct.pack("<i", stub_rva - (site_rva + 5)) + b"\x90" * 3
    if cur != patched:
        if cur[:4] != b"\x48\x89\x9c\x24":
            raise PatchError(f"#14 redirect 字节不符@{hex(red_fo)}: {cur.hex()}")
        spill = struct.unpack_from("<i", cur, 4)[0]
    else:
        # 已补丁: 桩头 4 字节就是 spill 的重放(disp 已 +8), 反推 stock disp
        spill = struct.unpack_from("<i", data, stub_fo + 4)[0] - 8

    # 桩内 rsp 比调用者低 8(返回地址), 所有栈槽 +8。
    # props/attrs 相对 spill 槽的位移由参数区布局决定(版本无关): props=spill-0x290, attrs=spill-0x258。
    _props = spill - 0x290 + 8
    _attrs = spill - 0x258 + 8
    stub = (
        b"\x48\x89\x9c\x24" + struct.pack("<i", spill + 8)          # mov [rsp+s],rbx (重放)
        + b"\x48\x81\xa4\x24" + struct.pack("<i", _props) + bytes.fromhex("fff3ffff")   # props &= ~0xC00
        + b"\x48\x83\x8c\x24" + struct.pack("<i", _props) + b"\x08"                      # props |= 0x08
        + b"\x48\x81\xa4\x24" + struct.pack("<i", _attrs) + bytes.fromhex("fff3ffff")   # attrs &= ~0xC00
        + b"\x48\x83\x8c\x24" + struct.pack("<i", _attrs) + b"\x08"                      # attrs |= 0x08
        + b"\xc3"
    )
    cur_stub = bytes(data[stub_fo : stub_fo + len(stub)])
    if cur_stub not in (stub, b"\xcc" * len(stub)):
        raise PatchError(f"#14 stub 位置被占用@{hex(stub_fo)}: {cur_stub.hex()}")
    return [
        ({"id": "selection_reverse_stub_14", "domain": "tui-styles",
          "note": "#14 选中行 Reverse 桩: 重放 rbx spill + 参数 Style props/attrs 清 fg|bg 置 reverse (51B, google_i 洞)"},
         stub_fo, stub),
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
    stub_len = 45
    if leaf_raw + 0x390 + stub_len > leaf_raw + 0x400:
        raise PatchError("[#17] .agi49h 0x390 起放不下桩")
    cur_stub = bytes(data[leaf_raw + 0x390 : leaf_raw + 0x390 + stub_len])

    # 参数块在栈上的位置 = 帧大小 + 0x18; 以 v1.5.20(帧 0x38, 基准槽位 0x120/0x70)为基准
    # 按帧增长量整体平移, 这样 v1.5.21(帧 0x4f8) 的槽位自动变成 0x5e0/0x530。
    frame = None
    for k in range(f0, min(f1, f0 + 0x40) - 7):
        if data[k : k + 3] == b"\x48\x81\xec":            # sub rsp, imm32
            frame = struct.unpack_from("<I", data, k + 3)[0]
            break
    if frame is None:
        raise PatchError("#17 glamourStyle 找不到 `sub rsp, imm32`")
    delta = frame - 0x38
    src1, src2 = 0x120 + delta, 0x128 + delta             # palette+0xD0 接口 (itab, data)
    dst1, dst2 = 0x70 + delta, 0x78 + delta               # palette+0x20 接口 (itab, data)

    # 锚: mov rdx,rax ; xor eax,eax ; rep stosq ; cmp rbx,8   (v1.5.21 起紧随的是 jne,
    # v1.5.20 是 jg —— 都把 12B 窗口让给 call, 条件分支留在原处, 由桩重放 cmp 提供标志)
    anchor = bytes.fromhex("4889c231c0f348ab4883fb08")
    hits = [k for k in range(f0, min(f1, f0 + 0x100) - 12)
            if bytes(data[k : k + 12]) == anchor]
    call_hits = []
    for k in range(f0, min(f1, f0 + 0x100) - 5):
        if data[k] == 0xE8:
            rel = struct.unpack_from("<i", data, k + 1)[0]
            if pe_backend.file_off_to_rva(secs, k) + 5 + rel == stub_rva:
                call_hits.append(k)
    if hits:
        if len(hits) != 1:
            raise PatchError(f"#17 锚点命中 {len(hits)} 处: {[hex(h) for h in hits]}")
        hook_fo = hits[0]
    elif call_hits:
        if len(call_hits) != 1:
            raise PatchError(f"#17 已补丁形态 call 命中 {len(call_hits)} 处: {[hex(h) for h in call_hits]}")
        hook_fo = call_hits[0]
    else:
        raise PatchError("#17 glamourStyle 里既找不到 stock 锚点, 也找不到指向桩的 call")

    # 桩: 重放被覆盖的 12B(mov rdx,rax / xor eax,eax / rep stosq / cmp rbx,8),
    #     再把 palette+0xD0 接口拷到 palette+0x20, ret。返回后执行原地的 `jne/jg`,
    #     标志由桩末尾的 cmp 提供; mov 系列不改标志, 因此条件分支照原样生效。
    #   rsp' = call 后 = (rbp-frame)-8 ; 参数块(rbp+0x10) = rsp' + (frame+0x18)
    blk = _X64Block(stub_rva)
    blk.raw(bytes.fromhex("4889c2"))                                        # mov rdx,rax
    blk.raw(bytes.fromhex("31c0"))                                          # xor eax,eax
    blk.raw(bytes.fromhex("f348ab"))                                        # rep stosq
    blk.raw(bytes.fromhex("4883fb08"))                                      # cmp rbx,8
    blk.raw(b"\x48\x8b\x84\x24" + struct.pack("<I", src1))                  # mov rax,[rsp+src1]
    blk.raw(b"\x48\x89\x84\x24" + struct.pack("<I", dst1))                  # mov [rsp+dst1],rax
    blk.raw(b"\x48\x8b\x84\x24" + struct.pack("<I", src2))                  # mov rax,[rsp+src2]
    blk.raw(b"\x48\x89\x84\x24" + struct.pack("<I", dst2))                  # mov [rsp+dst2],rax
    blk.raw(b"\xc3")                                                        # ret
    stub = blk.build()
    if len(stub) > stub_len:
        raise PatchError(f"[#17] 桩超长: {len(stub)}B > {stub_len}B")

    red_rva = pe_backend.file_off_to_rva(secs, hook_fo)
    patched = b"\xe8" + struct.pack("<i", stub_rva - (red_rva + 5)) + b"\x90" * 7
    cur = bytes(data[hook_fo : hook_fo + 12])
    if cur != anchor and cur != patched:
        raise PatchError(f"#17 hook 字节不符@{hex(hook_fo)}: {cur.hex()}")
    if cur_stub not in (stub, b"\xcc" * stub_len, b"\x00" * stub_len, b""):
        raise PatchError(f"#17 stub 位置被占用@.agi49h+0x390: {cur_stub.hex()}")

    return [
        ({"id": "code_color_stub_17", "domain": "tui-styles",
          "note": "#17 Code.Color 桩: 重放 mov rdx,rax/xor/rep stosq/cmp + 参数副本 "
                  "palette+0x20 <- palette+0xD0 (45B, .agi49h+0x390)"},
         leaf_raw + 0x390, stub),
        ({"id": "code_color_redirect_17", "domain": "tui-styles",
          "note": "#17 glamourStyle prologue 12B(mov rdx,rax;xor;rep stosq;cmp rbx,8) -> call stub + 7nop"},
         hook_fo, patched),
    ]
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

    # 终端宽度是入口 rcx, 序言把它溢出到帧里; 位移随版本变(v1.5.18=0x116b8, v1.5.30=0x11958),
    # 写死会让整宽背景条的 width 取到垃圾。这里从 `mov qword [rsp+disp], rcx` 现读。
    width_hits, pos = [], f0
    while pos < min(f1, f0 + 0x100):
        k = data.find(b"\x48\x89\x8c\x24", pos, min(f1, f0 + 0x100))
        if k < 0:
            break
        d = struct.unpack_from("<i", data, k + 4)[0]
        if 0x1000 < d < 0x40000:
            width_hits.append(d)
        pos = k + 1
    if not width_hits:
        raise PatchError("#24 序言里找不到 rcx(终端宽度)的溢出槽")
    width_disp = width_hits[0]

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
        cave_fo = _section_slot_fo(data, "google_i", _S24_DELTA)  # 段内偏移版本无关(v1.5.19+ 段整体位移)

    cur = bytes(data[cave_fo : cave_fo + _S24_CODE])
    if cur not in (b"\xcc" * _S24_CODE, cur) or not (cur == b"\xcc" * _S24_CODE or cur[:4] == bytes.fromhex("48c70424")):
        raise PatchError(f"#24 cave 位置被占用@{hex(cave_fo)}")

    site_rva = pe_backend.file_off_to_rva(secs, site_fo)
    cave_rva = pe_backend.file_off_to_rva(secs, cave_fo)
    blk = _X64Block(cave_rva)
    blk.raw(bytes.fromhex("48c7042400280000"))     # mov qword [rsp], 0x2800 (props: 整宽背景)
    blk.raw(b"\x48\x8b\x84\x24" + struct.pack("<i", width_disp))   # mov rax,[rsp+width_disp] (终端宽度)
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


def _resolve_command_elbow_reply(data: bytes, funcs: dict, cfg: dict) -> list:
    """#48a: 命令输出下的肘部 `⎿` 改用「回复样式」而不是 Styles[0](用户条)。

    input=PE 字节 + 符号表 + cfg(symbol=renderCommandOutput); output=[(站点, lea 的 disp32 偏移, 新 disp)];
    预期=以 `lea rcx,[rip+"  ⎿  "]` 为锚;
         - 肘部样式拷贝 = 锚后第一条 `lea rdx,[rsp+disp32]`;
         - 回复样式偏移 = 锚前最近一条 `lea rdx,[rsp+disp32]`(回复正文刚用它渲染);
         把肘部 disp 改成回复样式偏移(与上游 _reply_style_before 同语义)。
         幂等: 已补丁时两者相等, 再写一次仍是同字节。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = _IMAGE_BASE
    va = lambda fo: IB + pe_backend.file_off_to_rva(secs, fo)
    sym = cfg.get("symbol", "renderCommandOutput")
    if sym not in funcs:
        raise PatchError(f"[{cfg['id']}] 缺少符号 {sym}")
    lo, hi = funcs[sym]

    # 肘部串 `  ⎿  ` 的 lea rcx,[rip+disp](48 8d 0d)
    elbow_lea = None
    k = lo
    while k < hi - 7:
        if data[k : k + 3] == b"\x48\x8d\x0d":
            disp = struct.unpack_from("<i", data, k + 3)[0]
            tgt = pe_backend.rva_to_file_off(secs, (va(k) + 7 + disp) - IB)
            if tgt is not None and data[tgt : tgt + 7] == "  \u23bf  ".encode("utf-8"):
                elbow_lea = k
                break
        k += 1
    if elbow_lea is None:
        raise PatchError(f"[{cfg['id']}] 未找到 `⎿` 肘部串的 lea")

    def _is_lea_rdx_rsp(o: int) -> bool:
        return data[o : o + 4] == b"\x48\x8d\x94\x24"

    # 肘部样式拷贝: 锚后第一条 lea rdx,[rsp+disp]
    elbow_style = None
    k = elbow_lea + 3
    while k < hi - 8:
        if _is_lea_rdx_rsp(k):
            elbow_style = k
            break
        k += 1
    if elbow_style is None:
        raise PatchError(f"[{cfg['id']}] 肘部串后未找到样式拷贝 lea rdx,[rsp+]")

    # 回复样式: 锚前最近一条 lea rdx,[rsp+disp]
    reply_style = None
    k = elbow_lea - 8
    while k >= lo:
        if _is_lea_rdx_rsp(k):
            reply_style = k
            break
        k -= 1
    if reply_style is None:
        raise PatchError(f"[{cfg['id']}] 肘部串前未找到回复样式 lea rdx,[rsp+]")

    reply_disp = struct.unpack_from("<i", data, reply_style + 4)[0]
    new_disp = struct.pack("<i", reply_disp)
    return [({"id": cfg["id"], "domain": cfg.get("domain", ""), "note": cfg.get("note", "")},
             elbow_style + 4, new_disp)]


# ---------------------------------------------------------------------------
# Site #15(statusline-refresh): 15s 空闲刷新状态栏。
#
# 上游 macOS(v1.5.26+)把 500ms ticker case 的 56B handler 原地改成门控, 命中就 triggerStatusLineUpdate,
# 然后跳到与它逐字节等价的"孪生 handler"继续跑。x64 这份编译器输出里 ticker case 与相邻 case 也是
# 一对逐字节相同的 handler, 但函数体内没有 >=8B 的 INT3 空洞 -> 门控放 .agi49h 追加段
# (与 #3a2/#3a3/#2 同一手法, 已在 live 验证可 call Go), 原地只把 handler 首指令换成 jmp,
# 桩里门控后回放该指令再跳回 handler+8。语义与上游一致: 每 500ms tick 检查, 距上次刷新 >=15s 才刷。
#
# ticker case 的索引不写死: 与上游一样按 select 的 case 数组推 —— NewTicker 槽 -> Ticker.C 槽 ->
# 该 channel 写进 cas0 + 16*k 的落点 -> k, 再拿 k 去分派链里取 handler。case 顺序变了也不会打错地方。
_S15_STUB_DELTA = 0x620          # .agi49h 段内偏移(#2 桩止于 0x614, 0x620 起空闲)
_S15_IDLE_NS = 15_000_000_000    # 上游 gate 的 15s
_S15_TICK_NS = 500_000_000       # 上游 ticker 的 500ms
_S15_HDR = 0x20                  # 桩头: magic(4) + 首指令长度(1) + 首指令(<=27), 门控从 +0x20 开始
_S15_MAGIC = b"S15\x01"


def _resolve_site15_statusline(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """Site #15: userInputLoop 的 500ms ticker case 里做 15s 空闲 statusline 刷新(上游 v1.5.26+ 语义)。

    input=PE 字节 + 符号边界; output=[(桩站点, 桩字节), (门控站点, handler 首指令替换)];
    预期=stock/已补丁两种形态幂等; 结构不符(符号/字段/ticker case/分派链)直接报错, 不盲打。
    """
    for sym in ("userInputLoop", "triggerStatusLineUpdate", "StatusLineRunnerRun", "timeSince"):
        if sym not in funcs:
            raise PatchError(f"[#15] 缺少符号 {sym}")
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

    secs = pe_backend.parse_pe_sections(data)
    rva = lambda off: pe_backend.file_off_to_rva(secs, off)
    u0, u1 = funcs["userInputLoop"]
    t0, t1 = funcs["triggerStatusLineUpdate"]
    r0, r1 = funcs["StatusLineRunnerRun"]
    since_off = funcs["timeSince"][0]

    # 1) StatusLineRunner.Run 里唯一 `call time.Since`, 紧邻三条时间字段加载给出 wall/ext/loc。
    calls = [
        k for k in range(r0, r1 - 5)
        if data[k] == 0xE8 and k + 5 + struct.unpack_from("<i", data, k + 1)[0] == since_off
    ]
    if len(calls) != 1:
        raise PatchError(f"[#15] Run 内 `call time.Since` 命中 {len(calls)} 处(期望1)")
    seq = bytes(data[calls[0] - 12 : calls[0]])
    if seq[0:3] != b"\x48\x8b\x5a" or seq[4:7] != b"\x48\x8b\x4a" or seq[8:11] != b"\x48\x8b\x42":
        raise PatchError(f"[#15] Run 的时间字段加载形态变了: {seq.hex()}")
    ext, loc, wall = seq[3], seq[7], seq[11]

    # 2) Run 的 disabled 标志(唯一 `cmp byte [rdx+disp],0`)。
    dis = [
        (k, data[k + 2]) for k in range(r0, calls[0] - 3)
        if data[k] == 0x80 and 0x78 <= data[k + 1] <= 0x7F and data[k + 3] == 0
    ]
    if len(dis) != 1:
        raise PatchError(f"[#15] Run 内 disabled 判定命中 {len(dis)} 处(期望1)")
    disabled = dis[0][1]

    # 3) triggerStatusLineUpdate 里的 runner 字段(唯一 `mov rsi,[rdx+disp32]`)。
    runs = [
        struct.unpack_from("<I", data, k + 3)[0]
        for k in range(t0, t1 - 6)
        if bytes(data[k : k + 3]) == b"\x48\x8b\xb2"
    ]
    if len(runs) != 1:
        raise PatchError(f"[#15] triggerStatusLineUpdate 内 runner 字段命中 {len(runs)} 处(期望1)")
    runner = runs[0]

    # 4) 反汇编 userInputLoop, 按指令语义找 ticker 槽 -> channel 槽 -> case 索引 -> handler。
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(bytes(data[u0:u1]), _IMAGE_BASE + rva(u0)))

    def mem(op_ins, i: int = 0):
        """取单基址 `[base+disp32]` 操作数。output=(base 名, disp) 或 None。"""
        if i >= len(op_ins.operands):
            return None
        op = op_ins.operands[i]
        if op.type != X86_OP_MEM or op.mem.base == 0 or op.mem.index != 0:
            return None
        return op_ins.reg_name(op.mem.base), op.mem.disp

    def reg(op_ins, i: int = 0):
        """取寄存器操作数名。output=寄存器名 或 None。"""
        if i >= len(op_ins.operands) or op_ins.operands[i].type != X86_OP_REG:
            return None
        return op_ins.reg_name(op_ins.operands[i].reg)

    # 4a) NewTicker: `mov eax,500ms; call time.NewTicker; mov [rsp+T],rax`。
    ticks = [
        i for i in range(len(ins) - 2)
        if ins[i].mnemonic == "mov" and reg(ins[i], 0) == "eax"
        and ins[i].operands[1].type == X86_OP_IMM and ins[i].operands[1].imm == _S15_TICK_NS
        and ins[i + 1].mnemonic == "call"
        and ins[i + 2].mnemonic == "mov" and reg(ins[i + 2], 1) == "rax"
        and (m := mem(ins[i + 2])) is not None and m[0] == "rsp"
    ]
    if len(ticks) != 1:
        raise PatchError(f"[#15] 500ms NewTicker 形态命中 {len(ticks)} 处(期望1)")
    tick_slot = mem(ins[ticks[0] + 2])[1]

    # 4b) ticker.C: `mov rX,[rsp+T]; mov rX,[rX]; mov [rsp+C],rX`。
    chans = []
    for i in range(len(ins) - 2):
        a = mem(ins[i], 1)
        r = reg(ins[i], 0)
        if not a or a != ("rsp", tick_slot) or not r:
            continue
        if ins[i + 1].mnemonic != "mov" or mem(ins[i + 1], 1) != (r, 0) or reg(ins[i + 1], 0) != r:
            continue
        c = mem(ins[i + 2], 0)
        if ins[i + 2].mnemonic == "mov" and c and c[0] == "rsp" and reg(ins[i + 2], 1) == r:
            chans.append(c[1])
    if len(chans) != 1:
        raise PatchError(f"[#15] Ticker.C 槽命中 {len(chans)} 处(期望1)")
    chan_slot = chans[0]

    # 4c) cas0: `call` 后紧跟 `test rax,rax`; 最近的 `lea rax,[rsp+B]` 就是 case 数组基址。
    #     用户 loop 里可能不止一个 select -> 用 ticker channel 的 case 落点筛出唯一一致的那个。
    sels = []
    for i in range(1, len(ins) - 1):
        if ins[i].mnemonic != "call" or ins[i + 1].mnemonic != "test" or reg(ins[i + 1], 0) != "rax":
            continue
        for j in range(i - 1, max(-1, i - 17), -1):
            if ins[j].mnemonic == "lea" and reg(ins[j], 0) == "rax":
                m = mem(ins[j], 1)
                if m and m[0] == "rsp":
                    sels.append((i, m[1]))
                break

    # 4d) ticker channel 写进 case 数组的哪个 16B 槽 -> case 索引。
    def _cases_for(base: int) -> list[int]:
        out = []
        for i in range(len(ins) - 1):
            a = mem(ins[i], 1)
            r = reg(ins[i], 0)
            if not a or a != ("rsp", chan_slot) or not r:
                continue
            e = mem(ins[i + 1], 0)
            if ins[i + 1].mnemonic != "mov" or not e or e[0] != "rsp" or reg(ins[i + 1], 1) != r:
                continue
            if e[1] < base or (e[1] - base) % 16:
                continue
            out.append((e[1] - base) // 16)
        return out

    picks = []
    for _i, b in sels:
        got = _cases_for(b)
        if len(got) == 1 and got[0] <= 63:
            picks.append((b, got[0]))
    if len(picks) != 1:
        raise PatchError(f"[#15] selectgo/ticker case 组合命中 {picks} (期望1)")
    base, case_index = picks[0]

    # 4e) 分派链: `cmp rax,case_index; je handler`。
    targets = [
        ins[i + 1].operands[0].imm for i in range(len(ins) - 1)
        if ins[i].mnemonic == "cmp" and reg(ins[i], 0) == "rax"
        and ins[i].operands[1].type == X86_OP_IMM and ins[i].operands[1].imm == case_index
        and ins[i + 1].mnemonic == "je" and ins[i + 1].operands[0].type == X86_OP_IMM
    ]
    if len(targets) != 1:
        raise PatchError(f"[#15] case {case_index} 分派命中 {len(targets)} 处(期望1)")
    handler_rva = targets[0] - _IMAGE_BASE
    handler_fo = pe_backend.rva_to_file_off(secs, handler_rva)
    if handler_fo is None or not (u0 <= handler_fo < u1):
        raise PatchError(f"[#15] 分派目标不在 userInputLoop 内: {handler_rva:#x}")

    # 5) handler 首指令(必须 >=5B 才能整条换成 jmp); 已补丁形态从桩头取原字节。
    leaf_raw, leaf_rva, _hdr = _ensure_leaf_section(data)
    stub_fo = leaf_raw + _S15_STUB_DELTA
    stub_rva = leaf_rva + _S15_STUB_DELTA
    gate_rva = stub_rva + _S15_HDR
    first = next(md.disasm(bytes(data[handler_fo : handler_fo + 16]), _IMAGE_BASE + handler_rva))
    patched = first.mnemonic == "jmp" and first.operands[0].type == X86_OP_IMM \
        and first.operands[0].imm - _IMAGE_BASE == gate_rva
    if patched:
        if bytes(data[stub_fo : stub_fo + 4]) != _S15_MAGIC:
            raise PatchError(f"[#15] 桩头 magic 不对: {data[stub_fo:stub_fo + 4].hex()}")
        n = data[stub_fo + 4]
        replay = bytes(data[stub_fo + 5 : stub_fo + 5 + n])
    else:
        n = first.size
        replay = bytes(data[handler_fo : handler_fo + n])
    if not 5 <= n <= 27:
        raise PatchError(f"[#15] handler 首指令长度 {n} 不在 5..27")

    # 6) 桩: 门控 15s -> triggerStatusLineUpdate, 回放首指令再跳回 handler+n。
    mgrs = [
        struct.unpack_from("<I", data, k + 4)[0]
        for k in range(u0, u0 + 0x80)
        if bytes(data[k : k + 4]) == b"\x48\x89\x84\x24"
    ]
    if not mgrs:
        raise PatchError("[#15] userInputLoop 序言里找不到 manager 槽")
    mgr = mgrs[0]
    mgr_load = b"\x48\x8b\x84\x24" + struct.pack("<I", mgr)        # mov rax,[rsp+MGR]
    blk = _X64Block(gate_rva)
    blk.raw(mgr_load)
    blk.raw(b"\x48\x85\xc0")                                       # test rax,rax
    blk.jcc("e", "cont")
    blk.raw(b"\x48\x8b\x80" + struct.pack("<I", runner))           # mov rax,[rax+runner]
    blk.raw(b"\x48\x85\xc0")
    blk.jcc("e", "cont")
    blk.raw(b"\x80\xb8" + struct.pack("<I", disabled) + b"\x00")   # cmp byte [rax+disabled],0
    blk.jcc("ne", "cont")
    blk.raw(b"\x48\x8b\x88" + struct.pack("<I", loc))              # mov rcx,[rax+loc]
    blk.raw(b"\x48\x8b\x98" + struct.pack("<I", ext))              # mov rbx,[rax+ext]
    blk.raw(b"\x48\x8b\x80" + struct.pack("<I", wall))             # mov rax,[rax+wall]
    blk.call(rva(since_off))                                       # time.Since(lastRun)
    blk.raw(b"\x48\xba" + struct.pack("<Q", _S15_IDLE_NS))         # mov rdx,15s
    blk.raw(b"\x48\x39\xd0")                                       # cmp rax,rdx
    blk.jcc("l", "cont")
    blk.raw(mgr_load)
    blk.call(rva(t0))                                              # triggerStatusLineUpdate(mgr)
    blk.label("cont")
    blk.raw(replay)
    blk.jmp(handler_rva + n)
    stub = _S15_MAGIC + bytes([n]) + replay.ljust(_S15_HDR - 5, b"\x00") + blk.build()
    if _S15_STUB_DELTA + len(stub) > 0x800:
        raise PatchError(f"[#15] 桩 {len(stub)}B 超出 .agi49h 段尾")
    redirect = b"\xe9" + struct.pack("<i", gate_rva - (handler_rva + 5)) + x64codec.nop(n - 5)

    # 7) 幂等: 原位置只接受 stock 首指令或本桩的 jmp; 桩槽只接受空(0/CC)或同一份桩。
    cur = bytes(data[handler_fo : handler_fo + n])
    if cur not in (replay, redirect):
        raise PatchError(f"[#15] handler 首 {n}B 漂移: {cur.hex()}")
    cur_stub = bytes(data[stub_fo : stub_fo + len(stub)])
    if cur_stub and cur_stub != stub and any(b not in (0x00, 0xCC) for b in cur_stub):
        raise PatchError(f"[#15] .agi49h +0x{_S15_STUB_DELTA:x} 被占用: {cur_stub[:16].hex()}")
    if patched and cur_stub != stub:
        raise PatchError("[#15] 已补丁形态下桩字节与重建结果不一致")
    return [
        ({"id": "statusline_idle_refresh_stub", "domain": "statusline-refresh",
          "note": f"#15 门控桩(.agi49h +0x{_S15_STUB_DELTA:x}): runner 非空且 time.Since(lastRun)>=15s -> "
                  f"triggerStatusLineUpdate(manager); 回放 handler 首指令后跳回 +{n}"},
         stub_fo, stub),
        ({"id": "statusline_idle_refresh_gate", "domain": "statusline-refresh",
          "note": f"#15 ticker case {case_index} handler 首 {n}B({replay.hex()}) -> jmp 门控桩"},
         handler_fo, redirect),
    ]
