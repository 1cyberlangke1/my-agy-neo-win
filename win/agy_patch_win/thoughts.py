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
    _IMAGE_BASE,
    _S53_BLOCK_STOCK,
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
    IB = _IMAGE_BASE
    va = lambda fo: IB + pe_backend.file_off_to_rva(secs, fo)
    if "stepContent" not in funcs:
        raise PatchError("[#53] 缺少符号 stepContent")
    sc0, sc1 = funcs["stepContent"]

    out: list[tuple[dict, int, bytes]] = []

    # 1. 运行中(未收尾) -> 空标题。找 `test rsi,rsi; je <目标>`:
    #    stock 目标 = mov rax,[rsp];test rax,rax;jg;xor ebx,ebx(空 header);
    #    已补丁目标 = 直接 31db;31c0(空 header 路径)。
    je_at = empty_at = None
    stock_tgt = None
    k = sc0
    while k < sc1 - 6:
        if data[k : k + 5] == b"\x48\x85\xf6\x0f\x84":
            rel = struct.unpack_from("<i", data, k + 5)[0]
            tfo = pe_backend.rva_to_file_off(secs, (va(k + 9) + rel) - IB)
            if tfo is not None:
                # stock: tfo+8 test rax,rax; tfo+0xb 条件跳; tfo+0xd xor ebx,ebx
                if (data[tfo + 8 : tfo + 11] == b"\x48\x85\xc0"
                        and data[tfo + 0xB : tfo + 0xC] in (b"\x7f", b"\x7e", b"\x7d", b"\x7c")
                        and data[tfo + 0xD : tfo + 0xF] == b"\x31\xdb"):
                    je_at = k + 3
                    stock_tgt = tfo
                    empty_at = tfo + 0xD
                    break
                # 已补丁: je 已指向空 header 路径(31db;31c0)
                if data[tfo : tfo + 2] == b"\x31\xdb" and data[tfo + 2 : tfo + 4] == b"\x31\xc0":
                    je_at = k + 3
                    empty_at = tfo
                    break
        k += 1
    if je_at is None or empty_at is None:
        raise PatchError("[#53] 未找到运行中(未收尾)判定 test rsi,rsi; je")
    if bytes(data[empty_at : empty_at + 2]) != b"\x31\xdb":
        raise PatchError(f"[#53] 空标题路径不在原位: {bytes(data[empty_at:empty_at+2]).hex()}")
    je_patched = b"\x0f\x84" + struct.pack("<i", empty_at - (je_at + 6))
    cur = bytes(data[je_at : je_at + 6])
    if stock_tgt is not None:
        je_stock = b"\x0f\x84" + struct.pack("<i", stock_tgt - (je_at + 6))
        if cur not in (je_stock, je_patched):
            raise PatchError(f"[#53] 运行中判定形态不符@{hex(je_at)}: {cur.hex()}")
    elif cur != je_patched:
        raise PatchError(f"[#53] 已补丁形态不符@{hex(je_at)}: {cur.hex()}")
    out.append(
        ({"id": "site53_running_empty_header", "domain": "cot-rendering",
          "note": "#53c: 未收尾的思考不造标题(test rsi,rsi 的 je 直接跳到把 header 存空的路径)"},
         je_at, je_patched)
    )

    # 2. 块顺序: body + "\n" + header。定位 "▾ Thinking" 的 lea 引用, 其后前两个
    #    36B concatstring3 装载块就是 A 块(展开) 与 B 块(整段重渲染)。
    think_fo = data.find("\u25be Thinking".encode("utf-8"), 0)
    if think_fo < 0:
        raise PatchError('[#53] 找不到 "▾ Thinking" 串')
    think_va = va(think_fo)
    think_ref = None
    k = sc0
    while k < sc1 - 7:
        if data[k] in (0x48, 0x4C) and data[k + 1] == 0x8D and (data[k + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", data, k + 3)[0]
            if va(k) + 7 + disp == think_va:
                think_ref = k
                break
            k += 7
        else:
            k += 1
    if think_ref is None:
        raise PatchError('[#53] 找不到 "▾ Thinking" 的 lea 引用')

    def _block_info(o: int):
        """识别 36B concatstring3 装载块(stock/已补丁两种形态)。

        input=候选偏移; output=(len_disp, sep_disp, ptr_disp, is_stock) 或 None;
        预期=header(ptr/len) 槽位 + sep + Join 正文的固定拼接块。
        """
        if o + 36 > sc1:
            return None
        if (data[o : o + 4] == b"\x48\x8b\x8c\x24"
                and data[o + 8 : o + 11] == b"\x48\x8d\x3d"
                and data[o + 15 : o + 20] == b"\xbe\x01\x00\x00\x00"
                and data[o + 20 : o + 23] == b"\x49\x89\xc0"
                and data[o + 23 : o + 26] == b"\x49\x89\xd9"
                and data[o + 26 : o + 28] == b"\x31\xc0"
                and data[o + 28 : o + 32] == b"\x48\x8b\x9c\x24"):
            return (struct.unpack_from("<i", data, o + 4)[0],
                    struct.unpack_from("<i", data, o + 11)[0],
                    struct.unpack_from("<i", data, o + 32)[0], True)
        if (data[o : o + 4] == b"\x4c\x8b\x8c\x24"
                and data[o + 8 : o + 11] == b"\x48\x8d\x3d"
                and data[o + 15 : o + 20] == b"\xbe\x01\x00\x00\x00"
                and data[o + 20 : o + 23] == b"\x48\x89\xd9"
                and data[o + 23 : o + 26] == b"\x48\x89\xc3"
                and data[o + 26 : o + 28] == b"\x31\xc0"
                and data[o + 28 : o + 32] == b"\x4c\x8b\x84\x24"):
            return (struct.unpack_from("<i", data, o + 4)[0],
                    struct.unpack_from("<i", data, o + 11)[0],
                    struct.unpack_from("<i", data, o + 32)[0], False)
        return None

    blocks = []
    k = think_ref + 1
    while k < sc1 - 36:
        info = _block_info(k)
        if info is not None:
            blocks.append((k, info))
            k += 36
        else:
            k += 1
    if len(blocks) < 2:
        raise PatchError(f"[#53] '▾ Thinking' 后仅 {len(blocks)} 个候选块(期望 A/B 两个)")

    def _mk_patched(info) -> bytes:
        len_disp, sep_disp, ptr_disp, _ = info
        p = (b"\x4c\x8b\x8c\x24" + struct.pack("<i", len_disp)   # mov r9,[rsp+len]  header 长度
             + b"\x48\x8d\x3d" + struct.pack("<i", sep_disp)     # lea rdi,[rip+sep]
             + b"\xbe\x01\x00\x00\x00"                           # mov esi,1
             + b"\x48\x89\xd9"                                   # mov rcx,rbx    正文长度
             + b"\x48\x89\xc3"                                   # mov rbx,rax    正文指针
             + b"\x31\xc0"                                       # xor eax,eax
             + b"\x4c\x8b\x84\x24" + struct.pack("<i", ptr_disp))  # mov r8,[rsp+ptr] header 指针
        if len(p) != 36:
            raise PatchError(f"[#53] 块重排长度 {len(p)}B != 36B")
        return p

    def _mk_stock(info) -> bytes:
        len_disp, sep_disp, ptr_disp, _ = info
        return (b"\x48\x8b\x8c\x24" + struct.pack("<i", len_disp)
                + b"\x48\x8d\x3d" + struct.pack("<i", sep_disp)
                + b"\xbe\x01\x00\x00\x00"
                + b"\x49\x89\xc0"
                + b"\x49\x89\xd9"
                + b"\x31\xc0"
                + b"\x48\x8b\x9c\x24" + struct.pack("<i", ptr_disp))

    for (blk_at, info), sid, note in (
        (blocks[0], "site53_block_body_then_header",
         "#53d: 展开块的顺序改成 body + \"\\n\" + header(上游同款对调)"),
        (blocks[1], "site53_b_block_body_then_header",
         "#53d: 整段重渲染的顺序也改成 body + \"\\n\" + 收尾行"),
    ):
        patched = _mk_patched(info)
        cur_blk = bytes(data[blk_at : blk_at + 36])
        if info[3]:
            if cur_blk != _mk_stock(info):
                raise PatchError(f"[#53] 块形态不符@{hex(blk_at)}: {cur_blk.hex()}")
        elif cur_blk != patched:
            raise PatchError(f"[#53] 已补丁块形态不符@{hex(blk_at)}: {cur_blk.hex()}")
        out.append(
            ({"id": sid, "domain": "cot-rendering", "note": note},
             blk_at, patched)
        )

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
    # A. token 分支: `mov rcx,[rsp+disp32]` + test rcx,rcx + (je stock / jmp 已补丁)
    #    栈偏移随版本变, 按指令形态扫(48 8b 8c 24 .... 48 85 c9 0f84|e9), 不写死字节。
    #    语义特征: token 判定分支命中(有 token)后紧跟 `call render.fmtDuration`(k+17, 因为
    #    test(3B)+je(6B) 共 9B 从 a_fo 开始, 下一指令在 a_fo+9 = k+17)。它区分了 stepContent 里
    #    另外两处同形 `mov rcx,[rsp+..];test rcx,rcx;je`。
    fmt_dur_fo = pe_backend.locate_symbols_pe(data, {"render.fmtDuration"}).get("render.fmtDuration")
    if fmt_dur_fo is None:
        raise PatchError("[site54] 未定位到 render.fmtDuration")
    fmt_dur_va = va(fmt_dur_fo[0])
    hits_a = []
    k = sc_lo
    while k < sc_hi - 20:
        is_stock = (data[k + 8 : k + 11] == b"\x48\x85\xc9"
                    and data[k + 11 : k + 13] == b"\x0f\x84")
        is_patched = data[k + 8 : k + 9] == b"\xe9"
        if data[k : k + 4] == b"\x48\x8b\x8c\x24" and (is_stock or is_patched):
            # 下一指令必须是 call fmtDuration(两种形态都在 k+17)
            if data[k + 17 : k + 18] == b"\xe8":
                rel = struct.unpack_from("<i", data, k + 18)[0]
                if va(k + 17 + 5) + rel == fmt_dur_va:
                    hits_a.append(k)
                    k += 9
                    continue
        k += 1
    if len(hits_a) != 1:
        raise PatchError(f"[site54] 期望 1 个 token 判定锚, 实得 {len(hits_a)}")
    a_fo = hits_a[0] + 8
    tok_va = va(a_fo + 9)
    if data[a_fo + 3 : a_fo + 5] == b"\x0f\x84":
        # stock: je 目标 = "Thought for %s" 分支, 直接读实际位移(布局随版本变, 不写死 0xbd)
        no_token_va = va(a_fo + 9) + struct.unpack_from("<i", data, a_fo + 5)[0]
    else:
        # 已补丁: je 已被 jmp 覆盖, 目标从 cave 的首个回跳? 无则退回旧常量(仅幂等场景)
        no_token_va = tok_va + 0xBD

    # B. 折叠路径入口: `movzx ecx,[rsp+disp32]` 后跟 `test cl,cl; je folded`
    #    栈偏移随版本变(1.5.27=0x22ff0), 按指令前缀扫 `0fb68c24` 不写死 disp。
    #    需在 cave 之前算好 expanded 标志的栈偏移(leaf 里的 cmp 要用它)。
    x_pat = bytes.fromhex("0fb68c24")
    x_hits = []
    pos = sc_lo
    while True:
        k = data.find(x_pat, pos, sc_hi)
        if k < 0:
            break
        t = data.find(bytes.fromhex("84c90f84"), k + 8, k + 40)
        if t >= 0:
            x_hits.append((k, t))
        pos = k + 1
    x_hits = [(k, t) for (k, t) in x_hits if t > a_fo]  # 折叠判断在 token 判定之后(排除另一处同形分支)
    if len(x_hits) != 1:
        raise PatchError(f"[site54] 期望 1 个 expanded 分支判断, 实得 {len(x_hits)}")
    x_k, test_at = x_hits[0]
    expanded_disp = struct.unpack_from("<i", data, x_k + 4)[0]
    folded_entry = va(test_at + 8) + struct.unpack_from("<i", data, test_at + 4)[0]
    folded_fo = pe_backend.rva_to_file_off(secs, folded_entry - IB)

    # cave: malloc_h 空洞尾部(与 #58 头部布局互不干扰); leaf 在前, "∴ %s" 格式串在后
    mall = next((s for s in secs if s.name == "malloc_h"), None)
    if mall is None:
        raise PatchError("[site54] 缺少 malloc_h 段")
    leaf_probe = b"\x80\xbc\x24" + struct.pack("<i", expanded_disp) + b"\x00"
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

    # 折叠行 Sprintf 装载块: 只在折叠路径区间内找 `mov ebx,5|6|7; lea rcx,[rsp+disp]; mov edi,2|1; mov esi,edi`
    #    栈偏移随版本变(1.5.27=0x22f58), 按结构扫而不是写死 disp。
    tails = (
        b"\xbb\x05\x00\x00\x00\x48\x8d\x8c\x24",
        b"\xbb\x06\x00\x00\x00\x48\x8d\x8c\x24",
        b"\xbb\x07\x00\x00\x00\x48\x8d\x8c\x24",
    )
    b_hits = []
    pos = folded_fo
    lim = min(sc_hi, folded_fo + 0x400)
    while True:
        found = min((k for t in tails for k in [data.find(t, pos, lim)] if k >= 0), default=-1)
        if found < 0:
            break
        # 结构: mov ebx,len(5B) + lea rcx,[rsp+disp32](8B) + mov edi,nargs(5B) + mov esi,edi(2B)
        if (data[found + 13 : found + 14] == b"\xbf"
                and data[found + 18 : found + 20] == b"\x89\xfe"):
            lead = found - 7
            if data[lead : lead + 3] == bytes.fromhex("488d05"):
                b_hits.append(lead)
        pos = found + 1
    if len(b_hits) != 1:
        raise PatchError(f"[site54] 期望 1 个折叠行 Sprintf 装载块, 实得 {len(b_hits)}")
    b_fo = b_hits[0]
    # 原装载块里的 `lea rcx,[rsp+disp32]` 参数块位置(版本相关)。
    # stock 折叠块格式是 "%s %s"(2 参): arg1=箭头 "▸", arg2=header 字符串; 只取 header
    # 需把参数块指针 +0x10。已补丁形态是 1 参、指针已指向 header, 不再平移(幂等)。
    b_arg_lea = bytearray(data[b_fo + 12 : b_fo + 20])
    _nargs = struct.unpack_from("<I", data, b_fo + 21)[0] if data[b_fo + 20 : b_fo + 21] == b"\xbf" else 0
    if _nargs == 2:
        _disp = struct.unpack_from("<i", b_arg_lea, 4)[0] + 0x10
        b_arg_lea[4:8] = struct.pack("<i", _disp)
    b_arg_lea = bytes(b_arg_lea)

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
        + b_arg_lea                                    # lea rcx,[rsp+disp](沿用版本实际参数块)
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


def _resolve_site54_snippet_len(data: bytes, funcs: dict, cfg: dict) -> list:
    """#54e/#54f: 折叠 snippet 拼接长度改 0 —— 去缩进(2->0) / 去换行(1->0)。

    input=PE 字节 + 符号表 + cfg(kind=e|f, verify_after); output=[(站点, 偏移, 目标字节)];
    预期=以 stepContent 内唯一 `call render.collapsedThinkingSnippet` 为锚, 向后扫目标
         `mov ecx,<2>`(e) 或 `mov esi,<1>`(f); stock 与已补丁两种形态都认(幂等)。
    """
    secs = pe_backend.parse_pe_sections(data)
    IB = _IMAGE_BASE
    va = lambda fo: IB + pe_backend.file_off_to_rva(secs, fo)
    sym = cfg.get("symbol", "stepContent")
    if sym not in funcs:
        raise PatchError(f"[{cfg['id']}] 缺少符号 {sym}")
    sc_lo, sc_hi = funcs[sym]
    cts = pe_backend.locate_symbols_pe(data, {"render.collapsedThinkingSnippet"}).get(
        "render.collapsedThinkingSnippet")
    if cts is None:
        raise PatchError(f"[{cfg['id']}] 未定位到 render.collapsedThinkingSnippet")
    cts_va = va(cts[0])

    anchors = []
    k = sc_lo
    while k < sc_hi - 5:
        if data[k] == 0xE8 and va(k + 5) + struct.unpack_from("<i", data, k + 1)[0] == cts_va:
            anchors.append(k)
        k += 1
    if len(anchors) != 1:
        raise PatchError(f"[{cfg['id']}] call collapsedThinkingSnippet 命中 {len(anchors)} 处(期望1)")
    call_end = anchors[0] + 5

    kind = cfg["kind"]
    if kind == "e":
        forms = [bytes.fromhex("b902000000"), bytes.fromhex("31c9909090")]
    elif kind == "f":
        forms = [bytes.fromhex("be01000000"), bytes.fromhex("31f6909090")]
    else:
        raise PatchError(f"[{cfg['id']}] 未知 kind={kind}")
    patch = forms[1]
    vf = bytes.fromhex(cfg["verify_after"]) if cfg.get("verify_after") else b""

    hits = []
    pos = call_end
    lim = min(sc_hi, call_end + 0x200)
    while True:
        found = -1
        for p in forms:
            i = data.find(p, pos, lim)
            if i >= 0 and (found < 0 or i < found):
                found = i
        if found < 0:
            break
        if not vf or bytes(data[found + 5 : found + 5 + len(vf)]) == vf:
            hits.append(found)
        pos = found + 1
    hits = sorted(set(hits))
    if len(hits) != 1:
        raise PatchError(f"[{cfg['id']}] 目标 mov 命中 {len(hits)} 处(期望1): {[hex(h) for h in hits]}")
    return [({"id": cfg["id"], "domain": cfg.get("domain", ""), "note": cfg.get("note", "")},
             hits[0], patch)]
