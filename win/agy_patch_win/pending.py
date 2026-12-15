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
    GEMINI_BAND_DARK,
    GEMINI_BAND_LIGHT,
    PatchError,
    SPINNER_BREATH,
    SPINNER_STOCK,
    _BAND_DARK_STOCK,
    _BAND_LIGHT_STOCK,
    _EPOCH_MS,
    _IMAGE_BASE,
    _S49K_LEA_OFF,
    _S49K_MOV_LINE,
    _S49K_SEQ,
    _S50_DEEP,
    _S50_P1,
    _S50_P2,
    _S50_RUN,
    _S50_THINK,
    _S56_MAGIC,
    _X64Block,
    _breath_frame,
    _calls_to,
    _disasm_at,
    _ensure_leaf_section,
    _find_fn_padding,
    _s50_load,
    _s50_store,
    _site49_rgba,
    _verb_records,
)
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
    # v1.5.20: call 后跟 4B `0f1f4000` nop -> +9; v1.5.21 没有 nop -> +5。两种都认。
    region_fo = deco_call + (9 if bytes(data[deco_call + 5:deco_call + 9]) == bytes.fromhex("0f1f4000") else 5)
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
        for fo, ins in _disasm_at(data, cat_call + 5, min(pv1, cat_call + 5 + 0x40)):  # v1.5.20: je 汇合点移到 +0x26, 窗口需 >0x20
            if ins.mnemonic.startswith("j"):
                out_fo = fo
                break
        if out_fo is None:
            raise PatchError(f"[{cfg['id']}] concatstring3 之后找不到 join 的汇合分支")

        # 覆盖 deco_call+5 .. join 体 之间的整段: 7 条"没有装饰时怎么走"的旧逻辑,
        # 外加 join 自己的三条参数装载(mov rcx,rbx / lea rdi,sep / mov esi,1) —— 它们被本补丁重写。
        region_len = body_fo - region_fo
        old = [i.mnemonic for _, i in _disasm_at(data, region_fo, body_fo)]
        # v1.5.20: 函数体重构, movzx/test 之间与 jmp 前后多出若干 mov(共 13 条)。
        if old != ["test", "jne", "movzx", "test", "movzx", "mov", "mov", "mov", "jmp", "mov", "mov", "lea", "mov"]:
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
    extra_stub = None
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
        # 已补丁(v1.5.21 cave 路径): 相加已被本站点改成 `jmp .agi49h+0x540`
        _fr, _fv, _fh = _ensure_leaf_section(data)
        _tgt = _fv + 0x540
        for k in range(pl0, pl1 - 5):
            if (data[k] == 0xE9
                    and pe_backend.file_off_to_rva(secs, k) + 5
                    + struct.unpack_from("<i", data, k + 1)[0] == _tgt):
                add_fo = k
                break
    if add_fo is None:
        raise PatchError(f"[{cfg['id']}] populateLayout 里找不到待办行预留的相加")

    if data[add_fo] == 0xE9:
        # 已补丁形态(cave 路径): jmp(5) + 6xNOP, 原样回放
        reserve_len = 11
        if bytes(data[add_fo + 5 : add_fo + 11]) != b"\x90" * 6:
            raise PatchError(f"[{cfg['id']}] 预留行桩后不是 6xNOP@{hex(add_fo)}")
        reserve_patch = bytes(data[add_fo : add_fo + 11])
    else:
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
            if pad_insn is not None and pad_insn.mnemonic == "nop" and pad_insn.size >= grow:
                reserve_len = seq[0][1].size + mov_len + pad_insn.size
                reserve_patch = (
                    b"\x48\x8d\x0c\x4a"                       # lea rcx,[rdx+rcx*2]
                    + bytes(data[add_fo + seq[0][1].size : add_fo + seq[0][1].size + mov_len])
                    + b"\x90" * (pad_insn.size - grow)
                )
            else:
                # v1.5.21: add 后面直接是 call, 没有 nop 可用 -> add+mov 整段改跳 .agi49h 桩
                mv = seq[1][1]
                if mv.mnemonic != "mov" or not mv.op_str.startswith("qword ptr [rsp"):
                    raise PatchError(f"[{cfg['id']}] 预留行后不是 `mov [rsp+X],rcx`: {mv.op_str}")
                slot = mv.operands[0].mem.disp
                cover = seq[0][1].size + mov_len           # 被覆盖的字节数(add + mov)
                _lf_raw, _lf_rva, _lf_hdr = _ensure_leaf_section(data)
                stub_rva = _lf_rva + 0x540
                add_rva = pe_backend.file_off_to_rva(secs, add_fo)
                stub = (
                    b"\x48\x8d\x0c\x4a"                       # lea rcx,[rdx+rcx*2]
                    + b"\x48\x89\x8c\x24" + struct.pack("<I", slot)   # mov [rsp+slot],rcx
                    + b"\xe9" + struct.pack("<i", add_rva + cover - (stub_rva + 17))
                )
                if len(stub) != 17:
                    raise PatchError(f"[{cfg['id']}] 预留行桩长度 {len(stub)} != 17")
                reserve_len = cover
                reserve_patch = x64codec.jmp_rel32(add_rva + _IMAGE_BASE, stub_rva + _IMAGE_BASE) + b"\x90" * (cover - 5)
                out_stub = ({"id": "site49j_reserve_stub", "domain": cfg.get("domain", ""),
                             "note": "populateLayout 待办行预留翻倍桩(lea+mov+jmp), .agi49h+0x540"},
                            _lf_raw + 0x540, stub)
                extra_stub = out_stub
    if len(reserve_patch) != reserve_len:
        raise PatchError(f"[{cfg['id']}] 预留行补丁长度 {len(reserve_patch)} != {reserve_len}")

    head = [
        ({"id": cfg["id"], "domain": cfg.get("domain", ""), "note": cfg.get("note", "")},
         region_fo, tail_patch),
        ({"id": p["reserve_id"], "domain": cfg.get("domain", ""),
          "note": p.get("reserve_note", "")},
         add_fo, reserve_patch),
    ]
    return head + ([] if extra_stub is None else [extra_stub])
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
    # v1.5.31: Go 链接器把 8 个帧字面量在 __rodata 里逆序打包, 但 .data 数组仍按动画顺序排;
    # 按内容匹配 .data 里 8 个 (ptr, len=4) 帧表元素, 不依赖字面量连续或顺序。
    stock_frames = [SPINNER_STOCK[i * 4 : (i + 1) * 4] for i in range(8)]
    first_lit_fo = []
    for sec in secs:
        first_lit_fo.extend(find_all(stock_frames[0], sec.raw_ptr, sec.raw_ptr + sec.raw_size))
    stock_tables: list[int] = []
    for o0 in first_lit_fo:
        va0 = va(o0)
        for arr_off in find_all(struct.pack("<QQ", va0, 4), dlo, dhi):
            if arr_off + 16 * len(stock_frames) > dhi:
                continue
            ok = True
            for i, fb in enumerate(stock_frames):
                ptr, ln = struct.unpack_from("<QQ", data, arr_off + 16 * i)
                if ln != 4:
                    ok = False
                    break
                pfo = pe_backend.rva_to_file_off(secs, ptr - IB)
                if pfo is None or bytes(data[pfo : pfo + len(fb)]) != fb:
                    ok = False
                    break
            if ok:
                stock_tables.append(arr_off)
    if len(stock_tables) != 1:
        raise PatchError(f"[site49] braille 帧表命中 {len(stock_tables)} 处")
    stock_table_fo = stock_tables[0]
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
    # v1.5.20: `test r15,r15; je`(4d 85 ff 74 22) ; v1.5.21: `test rsi,rsi; je`(48 85 f6 74 2d)
    gate_stock = bytes.fromhex("4d85ff7422")
    gate_alt = bytes.fromhex("4885f6742d")
    gate_hits = find_all(gate_stock, rp_lo, rp_hi)
    itab_lea = bytes.fromhex("4c8d3d")                 # lea r15,[rip+itab]
    val_lea = bytes.fromhex("488d15")                  # lea rdx,[rip+value]
    if not gate_hits:
        gate_hits = find_all(gate_alt, rp_lo, rp_hi)
        itab_lea = bytes.fromhex("488d35")             # lea rsi,[rip+itab]
        val_lea = bytes.fromhex("4c8d05")              # lea r8,[rip+value]
    if len(gate_hits) == 1:
        gate_fo = gate_hits[0]
    elif not gate_hits:
        # 已补丁: 门里的 jmp 指向 .agi49h 里的桩(v1.5.21 起桩在追加段, 不写死 +0x36E)
        _lr, _lv, _lh = _ensure_leaf_section(data)
        cands = [k for k in range(rp_lo, rp_hi - 5)
                 if data[k] == 0xE9
                 and _lv <= rva(k) + 5 + struct.unpack_from("<i", data, k + 1)[0] < _lv + 0x800]
        if len(cands) != 1:
            raise PatchError(f"[site49] 已补丁形态下主题门 jmp 命中 {len(cands)} 处")
        gate_fo = cands[0]
        # 桩里的两条 lea 形式各版本寄存器不同 -> 按实际字节取
        s_rva0 = rva(gate_fo) + 5 + struct.unpack_from("<i", data, gate_fo + 1)[0]
        stub0 = _lr + (s_rva0 - _lv)
        itab_lea = bytes(data[stub0 : stub0 + 3])
        val_lea = bytes(data[stub0 + 7 : stub0 + 10])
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

    # v1.5.21: 函数尾 INT3 填充只剩 58B(全 .text), 桩统一落 .agi49h 追加段 +0x520
    _lf_raw, _lf_rva, _lf_hdr = _ensure_leaf_section(data)
    if data[gate_fo] == 0xE9:
        # 已补丁: 门里的 jmp 直接指出桩位置
        s_rva = rva(gate_fo) + 5 + struct.unpack_from("<i", data, gate_fo + 1)[0]
        if not _lf_rva <= s_rva < _lf_rva + 0x800:
            raise PatchError(f"[site49] 门里的桩位置越界: rva=0x{s_rva:x}")
        stub_fo = _lf_raw + (s_rva - _lf_rva)
    else:
        s_rva = _lf_rva + 0x520
        stub_fo = _lf_raw + 0x520
    stub_patch = (itab_lea + struct.pack("<i", itab_va - IB - (s_rva + 7))   # lea <itab 寄存器>,[rip+itab]
                  + val_lea + struct.pack("<i", value_va - IB - (s_rva + 14))  # lea <值寄存器>,[rip+&值]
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
    # v1.5.20 写死整块(含 rsp+0xec8/0xed0); v1.5.21 栈偏移会变 -> 只认核心
    #   nop ; test rcx,rcx ; je +4 ; mov rcx,[rcx+8]   , 前后各补 8B 的 mov
    core = bytes.fromhex("4885c97404488b4908")      # test rcx,rcx ; je +4 ; mov rcx,[rcx+8]
    hits = []
    pos = la_lo
    while True:
        i = data.find(core, pos, la_hi)
        if i < 0:
            break
        hits.append(i)
        pos = i + 1
    starts = []
    for h in hits:
        # 往前 16B 内找块首 `mov rcx,[rsp+imm32]`(nop 的编码长度各版本不同)
        for b in range(h - 16, h - 3):
            if bytes(data[b:b + 4]) == bytes.fromhex("488b8c24"):
                starts.append((b, h))
                break
    if len(starts) == 1:
        block_fo, core_at = starts[0]
        stock = bytes(data[block_fo:core_at + len(core) + 8])
    elif len(hits) == 1:
        # v1.5.30: 核心前导的 mov rcx 已被 0x400 字节清零循环隔开(>16B), 核心自身单独成块:
        # 叶子自己写 rcx=RGBA 类型描述符 + rdi=&rgba[stage], 回跳到核心之后(lea rax,[rsp+0xb08])。
        block_fo = core_at = hits[0]
        stock = bytes(data[core_at:core_at + len(core)])
    elif not hits:
        # 已补丁: runningLightAt 内唯一一条跳到 .agi49h 的 jmp
        _lr, _lv, _lh = _ensure_leaf_section(data)
        cands = [
            k for k in range(la_lo, la_hi - 5)
            if data[k] == 0xE9
            and _lv <= rva(k) + 5 + struct.unpack_from("<i", data, k + 1)[0] < _lv + 0x200
        ]
        if len(cands) != 1:
            raise PatchError(f"[site49h] 已补丁形态下 jmp 命中 {len(cands)} 处(期望1)")
        block_fo = cands[0]
        # 重定向长度 = jmp(5) + 尾部 NOP 数; 不能写死(块大小随版本变)
        _n = 0
        while data[block_fo + 5 + _n] == 0x90:
            _n += 1
        stock = bytes(5 + _n)
    else:
        raise PatchError(f"[site49h] DimFg 核心命中 {len(hits)} 处")
    back_rva = rva(block_fo) + len(stock)

    raw_off, leaf_rva, hdr_sites = _ensure_leaf_section(data)
    rgba_off = 0x180
    rgba_rva = leaf_rva + rgba_off
    epoch_rva = rgba_rva + 64

    blk = _X64Block(leaf_rva)
    blk.lea(1, rgba_type_va - IB)                    # rcx = color.RGBA 类型描述符
    # "now ms" = runningLightAt 的第 3 个参数(rcx), 序言溢出到帧里; 位移随版本变
    # (v1.5.30=0x1068, 旧版 0x11e8), 写死会读到野值 => 呼吸色乱跳/溢出色板。
    ms_disp = None
    for _k in range(la_lo, min(la_hi, la_lo + 0x80)):
        if data[_k:_k + 4] == b"\x48\x89\x8c\x24":
            _d = struct.unpack_from("<i", data, _k + 4)[0]
            if 0x400 < _d < 0x40000:
                ms_disp = _d
                break
    if ms_disp is None:
        raise PatchError("[site49h] 序言里找不到 rcx(now ms)的溢出槽")
    blk.raw(b"\x4c\x8b\x84\x24" + struct.pack("<i", ms_disp))   # mov r8,[rsp+ms_disp] (now ms)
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
    # 一律按当前二进制重算: 叶子里的常量(now-ms 槽/epoch/rgba 表)属"可重算数据",
    # 回放旧字节会把上一版的过期常量固化住(#49h 曾因此继续读 0x11e8)。
    # 重算是确定性的 => 二次 apply 仍逐字节相同(幂等)。
    leaf_bytes = bytes(payload)
    redirect_bytes = redirect
    return hdr_sites + [
        ({"id": "site49h_stage_color_leaf", "domain": "palette-typography",
          "note": "叶子: 回合已走秒数 -> stage -> &rgba[stage](color.RGBA 类型, 蓝->紫->玫瑰)"},
         raw_off, leaf_bytes),
        ({"id": "site49h_redirect", "domain": "palette-typography",
          "note": "runningLightAt 的 DimFg 基色块 -> 跳叶子(不再读 palette[+0x130])"},
         block_fo, redirect_bytes),
    ]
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

    # v1.5.20 写死 [rdx+0x5c890]; v1.5.21 字段偏移漂了 -> 只认形状 `mov rbx,[rdx+imm32]; call`
    hits = [
        k for k in range(ac_lo, ac_hi - 9)
        if bytes(data[k : k + 3]) == b"\x48\x8b\x9a" and data[k + 7] == 0xE8
    ]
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
    blk.raw(b"\x48\x8b\x9a\x90\xc8\x05\x00")          # mov rbx,[rdx+0x5c890]  (重放被吃掉的指令, v1.5.20 字段漂移)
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
    pv_end = funcs["pendingLineView"][1]
    fit = funcs["fitPendingLabel"][0]
    cl = funcs["compactingLabel"][0]
    since_fo = funcs["timeSince"][0]
    dur_fo = funcs["fmtDuration"][0]
    cat_fo = funcs["concatstring2"][0]
    morestack = funcs["morestackNoctxt"][0] if "morestackNoctxt" in funcs else 0x95C60

    ell = "…".encode()
    rd = next((s for s in secs if s.name == ".rdata"), None)
    if rd is None:
        raise PatchError("[#50] 找不到 .rdata 段")
    # 1.5.21 起 .rdata 的 RVA 会变, 不能写死 0x46BA000 起扫 -> 改扫整段
    ell_fo = data.find(ell, rd.raw_ptr, rd.raw_ptr + rd.raw_size)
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
    # 汇合点形状: test rcx,rcx ; (xor eax,eax | mov eax,0) ; cmovg rax,rcx ; call <clamp> [nop...]
    # v1.5.20 起点 +0x3AA / 长 0x10; v1.5.21 把 xor 换成 mov eax,0(5B) 且尾部再无 5B nop
    # => 起点与长度都变, 因此按真实指令边界推, 不写死常量。
    pv_off = pv_len = None
    for k in range(pv, pv_end - 16):
        if bytes(data[k : k + 3]) != b"\x48\x85\xc9":          # test rcx,rcx
            continue
        n = k + 3
        if bytes(data[n : n + 2]) == b"\x31\xc0":              # xor eax,eax
            n += 2
        elif bytes(data[n : n + 5]) == b"\xb8\x00\x00\x00\x00":  # mov eax,0
            n += 5
        else:
            continue
        if bytes(data[n : n + 4]) != b"\x48\x0f\x4f\xc1":      # cmovg rax,rcx
            continue
        if data[n + 4] != 0xE8:                                # call <clamp>
            continue
        resume = n + 9
        while resume < pv_end:                                    # 跳过紧随的 padding nop
            if data[resume] == 0x90:
                resume += 1
            elif bytes(data[resume : resume + 5]) == b"\x0f\x1f\x44\x00\x00":
                resume += 5
            else:
                break
        pv_off, pv_len = n - pv, resume - n
        break
    if pv_off is None:
        # 已补丁: 本站点自己写入的 `jmp .agi49h+0x350` + 紧跟的 nop 串
        _lr, _lv, _lh = _ensure_leaf_section(data)
        stub_rva0 = _lv + 0x350
        for k in range(pv, pv_end - 5):
            if data[k] != 0xE9:
                continue
            if rva(k) + 5 + struct.unpack_from("<i", data, k + 1)[0] != stub_rva0:
                continue
            tail = k + 5
            while tail < pv_end and data[tail] == 0x90:
                tail += 1
            pv_off, pv_len = k - pv, tail - k
            break
    if pv_off is None:
        raise PatchError("[#50] pendingLineView 里既找不到 elapsed 汇合点, 也没有已补丁的 jmp")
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

def _resolve_pending_ellipsis(data: bytes, funcs: dict, cfg: dict) -> list[tuple[dict, int, bytes]]:
    """#50a/#50b/#50c: 把待办行里 "..." 的 lea 改指向已有的 "…"(3 字节 UTF-8), 等长改 disp32。

    input=字节 + 符号表 + cfg(symbol/nth); output=[(站点, disp32 的 fo, 新 disp)];
    预期=同函数内第 nth 个 lea->("..." 或 "…") 都算(幂等), 结构不符报错。
    """
    secs = pe_backend.parse_pe_sections(data)
    sym = cfg["symbol"]
    nth = int(cfg.get("nth", 0))
    if sym not in funcs:
        raise PatchError(f"[{cfg['id']}] 缺少符号 {sym}")
    f0, f1 = funcs[sym]
    # "…" 只在 .rdata 里找(避免命中 .text 代码里偶然的 E2 80 A6 假阳性); 3 字节定长读, 任何一个都行。
    rdata = next((s for s in secs if s.name == ".rdata"), None)
    if rdata is None:
        raise PatchError(f"[{cfg['id']}] 缺少 .rdata 段")
    ell = data.find(b"\xe2\x80\xa6", rdata.raw_ptr, rdata.raw_ptr + rdata.raw_size)
    if ell < 0:
        raise PatchError(f"[{cfg['id']}] .rdata 里找不到 \"…\"")
    ell_va = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, ell)
    hits: list[int] = []
    k = f0
    while k < f1 - 7:
        # 只认 `lea rdi,[rip+disp]`(48 8d 3d): concatstring 的 2 号串参数, 也就是省略号本身。
        # `lea r8,[rip+...]`(4c 8d 05) 是 site50 的分隔串, 不能算进来(否则与之冲突)。
        if data[k : k + 3] == b"\x48\x8d\x3d":
            disp = struct.unpack_from("<i", data, k + 3)[0]
            tfo = pe_backend.rva_to_file_off(secs, pe_backend.file_off_to_rva(secs, k) + 7 + disp)
            if tfo is not None and bytes(data[tfo:tfo + 3]) in (b"...", b"\xe2\x80\xa6"):
                hits.append(k)
            k += 7
        else:
            k += 1
    if len(hits) <= nth:
        raise PatchError(f"[{cfg['id']}] lea->省略号命中 {len(hits)} 处, 取不到第 {nth} 个")
    k = hits[nth]
    new_disp = ell_va - (_IMAGE_BASE + pe_backend.file_off_to_rva(secs, k) + 7)
    return [({"id": cfg["id"], "domain": cfg.get("domain", ""), "note": cfg.get("note", "")},
             k + 3, struct.pack("<i", new_disp))]
