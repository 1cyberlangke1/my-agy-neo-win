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
    # stock 里的 lea disp 各版本不同(和 B 块一样按实际二进制构造), 不能拿常量硬比
    blk_stock = (
        bytes.fromhex("488b8c2480140100")
        + b"\x48\x8d\x3d" + struct.pack("<i", sep_disp)
        + bytes.fromhex("be01000000")
        + bytes.fromhex("4989c0")
        + bytes.fromhex("4989d9")
        + bytes.fromhex("31c0")
        + bytes.fromhex("488b9c2448290200")
    )
    if cur_blk not in (blk_stock, blk_patched):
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
