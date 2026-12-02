"""Site #46/#47: 颜色主题通知 -> OSC 11 背景查询(动态落点, 版本无关)。

上游 ARM64 用 `go_type_descriptor` + `_text_tail_cave` 预算分层; Windows x64 对应物:
  - Dark/Light type descriptor: 用 v18 内容签名跨版本唯一搜索(.rdata 里的运行时类型记录);
  - rax=type / rbx=&zerobase: 从 tea.RequestBackgroundColor 开头两条 lea 动态提取(对齐上游 decode_adrp_add);
  - leaf 落点: .text 尾洞, 跳过 tool_marks 已占的前 9B, 从 +0x10 起 16B 对齐;
  - 回跳点: translateInputEvent 内 `mov rax,rbx;mov rbx,rcx;leave;ret` 唯一锚 +6 (leave;ret)。
全部 RIP 相对(ASLR 安全), apply 前后 produce 同一批站点(幂等)。
"""
from __future__ import annotations
import struct

import pe_backend
import capstone

from .base import (
    PatchError,
    _IMAGE_BASE,
    _ensure_leaf_section,
)

# v18 Dark/Light 通知的 interface type descriptor 内容签名(24B, 从 leaf lea 实际指向的 fo 起取)。
# 目标分别为 v18 fo 0xb90cff0(Dark, VA 0x14b90e1f0) / 0xb90d110(Light, VA 0x14b90e310)。
# ⚠ 签名起点必须 == leaf lea 目标, 否则 type_va 偏移 +0x10 导致比较失准; 前导 16 个零是记录头。
_TYPE1_SIG = bytes.fromhex(
    "00000000000000000000000000000000c58b2e800f010119"
)
_TYPE2_SIG = bytes.fromhex(
    "00000000000000000000000000000000f55169000f010119"
)
# leaf 长度(与 v18 一致: 54B 有效指令)。
_LEAF_LEN = 54
_LEAF_SLOT = 0x400          # .agi49h 段内偏移(color-scheme leaf)
_ANCHOR = bytes.fromhex("4889d84889cbc9c3")  # mov rax,rbx; mov rbx,rcx; leave;ret


def _find_unique(data: bytes, sig: bytes, lo: int = 0, hi: int = 0) -> int:
    """在 [lo,hi) 找 sig 的唯一命中; 找不到或不唯一报错。"""
    hits = []
    pos = lo
    limit = hi or len(data)
    while True:
        i = data.find(sig, pos, limit)
        if i < 0:
            break
        hits.append(i)
        pos = i + 1
        if len(hits) > 4:
            break
    if len(hits) != 1:
        raise PatchError(f"[#47] 类型签名 {sig.hex()[:16]} 命中 {len(hits)} 处(期望1)")
    return hits[0]


def _rbc_lea_targets(data: bytes, secs: list, rbc_fo: int) -> tuple[int, int]:
    """从 RequestBackgroundColor 开头两条 rip-relative lea 提取 rax=type / rbx=&zerobase。"""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    base = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, rbc_fo)
    out = []
    for ins in md.disasm(data[rbc_fo : rbc_fo + 16], base):
        if ins.mnemonic == "lea" and "[rip" in ins.op_str:
            disp = int(ins.op_str.split("+")[-1].rstrip("]"), 16)
            out.append(ins.address + ins.size + disp)
    if len(out) < 2:
        raise PatchError(f"[#47] RequestBackgroundColor 提不到两条 lea: {out}")
    return out[0], out[1]


def _encode_lea_rip(ins_va: int, target_va: int, prefix: bytes) -> bytes:
    """lea reg,[rip+disp32]; prefix 含操作码(如 48 8d 15), 长 7。"""
    disp = target_va - (ins_va + 7)
    return prefix + struct.pack("<i", disp)


def resolve_color_scheme(
    data: bytes, funcs: dict[str, tuple[int, int]]
) -> list[tuple[dict, int, bytes]]:
    """动态生成 #47 leaf + #46 redirect 两个站点(完全幂等)。

    input=PE 字节 + 符号边界; output=[(leaf 站点, leaf_fo, 54B), (redirect 站点, anchor_fo, 6B)];
    预期=apply 前后 produce 同一批站点; 所有目标 RIP 相对(ASLR 安全)。
    """
    if "RequestBackgroundColor" not in funcs or "translateInputEvent" not in funcs:
        raise PatchError("[#46/#47] 缺少符号 RequestBackgroundColor / translateInputEvent")
    secs = pe_backend.parse_pe_sections(data)

    # 1) rax=type / rbx=&zerobase (来自 RequestBackgroundColor)。
    rax_type_va, rbx_zero_va = _rbc_lea_targets(data, secs, funcs["RequestBackgroundColor"][0])

    # 2) Dark / Light interface type descriptor (内容签名跨版本唯一)。
    t1_fo = _find_unique(data, _TYPE1_SIG)
    t2_fo = _find_unique(data, _TYPE2_SIG)
    t1_va = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, t1_fo)
    t2_va = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, t2_fo)

    # 3) leaf 落点: 复用 tool_marks 的幂等 cave 定位(apply 前后同一位置), 从 +0x10 起 16B 对齐。
    #    _find_or_create_cave: 未补丁找 CC 洞首, 已补丁找已写入的 9B 字形 blob -> 都返回洞首。
    # v1.5.21: .text 尾部 CC 洞从 346B 缩到 58B, 放不下 54B leaf -> 改用 .agi49h 追加段(+0x400).
    leaf_raw, leaf_rva, _leaf_hdr = _ensure_leaf_section(data)
    leaf_fo = leaf_raw + _LEAF_SLOT
    leaf_va = _IMAGE_BASE + leaf_rva + _LEAF_SLOT   # _ensure_leaf_section 返回的是 RVA


    # 4) 回跳锚: translateInputEvent 内找 stock(mov rax,rbx;mov rbx,rcx;leave;ret)
    #    或已补丁(jmp rel32 -> leaf_va + NOP) 两种形态, 都能定位 join_fo(幂等)。
    tr0, tr1 = funcs["translateInputEvent"]
    join_fo = None
    pos = tr0
    while True:
        k = data.find(_ANCHOR, pos, tr1)
        if k < 0:
            break
        if join_fo is not None and join_fo != k:
            raise PatchError("[#46] stock 锚点不唯一")
        join_fo = k
        pos = k + 1
    if join_fo is None:
        # 已补丁: jmp rel32(5B) 目标是 leaf_va。
        for k in range(tr0, tr1 - 5):
            if data[k] != 0xE9:
                continue
            tgt = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, k) + 5 + struct.unpack_from("<i", data, k + 1)[0]
            if tgt == leaf_va:
                if join_fo is not None and join_fo != k:
                    raise PatchError("[#46] 已补丁跳转不唯一")
                join_fo = k
    if join_fo is None:
        raise PatchError("[#46] translateInputEvent 内找不到 stock 锚或已补丁跳转")
    join_va = _IMAGE_BASE + pe_backend.file_off_to_rva(secs, join_fo)
    epi_va = join_va + 6  # leave;ret 汇合点(leaf 回跳目标)

    # 5) 构造 leaf (54B, 与 v18 同结构, 全 RIP 相对)。
    leaf = bytearray()
    leaf += _encode_lea_rip(leaf_va + len(leaf), t1_va, bytes.fromhex("488d15"))  # lea rdx,[type1]
    leaf += bytes.fromhex("4839d3")                                                # cmp rbx,rdx
    je1 = len(leaf)
    leaf += b"\x74\x00"                                                            # je hit (回填)
    leaf += _encode_lea_rip(leaf_va + len(leaf), t2_va, bytes.fromhex("488d15"))  # lea rdx,[type2]
    leaf += bytes.fromhex("4839d3")                                                # cmp rbx,rdx
    jne1 = len(leaf)
    leaf += b"\x75\x00"                                                            # jne miss (回填)
    hit = len(leaf)
    leaf += _encode_lea_rip(leaf_va + len(leaf), rax_type_va, bytes.fromhex("488d05"))  # lea rax,[type]
    leaf += _encode_lea_rip(leaf_va + len(leaf), rbx_zero_va, bytes.fromhex("488d1d"))  # lea rbx,[zerobase]
    leaf += b"\xe9" + struct.pack("<i", epi_va - (leaf_va + len(leaf) + 5))       # jmp epi
    miss = len(leaf)
    leaf += bytes.fromhex("4889d84889cb")                                          # mov rax,rbx; mov rbx,rcx
    leaf += b"\xe9" + struct.pack("<i", epi_va - (leaf_va + len(leaf) + 5))       # jmp epi
    leaf[je1 + 1] = (hit - (je1 + 2)) & 0xFF
    leaf[jne1 + 1] = (miss - (jne1 + 2)) & 0xFF
    if len(leaf) != _LEAF_LEN:
        raise PatchError(f"[#47] leaf 长度 {len(leaf)} != {_LEAF_LEN}")

    # 6) redirect: 6B (jmp rel32 + 1 NOP), 与 v18 一致, 保留 +6 leave;ret。
    redirect = b"\xe9" + struct.pack("<i", leaf_va - (join_va + 5)) + b"\x90"

    # 7) 幂等校验: 当前字节必须是 stock(原 mov rax,rbx... + 全 CC) 或已补丁形态。
    cur_leaf = bytes(data[leaf_fo : leaf_fo + _LEAF_LEN])
    if cur_leaf != bytes(leaf) and any(b not in (0xCC, 0x00) for b in cur_leaf):   # EOF 之外读出来是空/零
        raise PatchError(f"[#47] leaf 落点字节漂移@{hex(leaf_fo)}: {cur_leaf.hex()[:40]}")
    cur_red = bytes(data[join_fo : join_fo + len(redirect)])
    if cur_red not in (_ANCHOR[: len(redirect)], redirect):
        raise PatchError(f"[#46] redirect 落点字节漂移@{hex(join_fo)}: {cur_red.hex()}")

    return [
        ({"id": "color_scheme_event_matcher_47_leaf", "domain": "color-scheme",
          "note": "#47: .text 尾洞写 matcher leaf(54B), 命中 Dark/Light 通知构造 backgroundColorMsg{type,&zerobase} 发 OSC11; 全 RIP 相对 ASLR 安全, 动态落点版本无关"},
         leaf_fo, bytes(leaf)),
        ({"id": "color_scheme_event_matcher_46_redirect", "domain": "color-scheme",
          "note": "#46: translateInputEvent default 分支 mov rax,rbx;mov rbx,rcx -> jmp leaf + NOP(6B, 保留 leave;ret)"},
         join_fo, redirect),
    ]
