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
    _SITE34_ANCHOR,
    _SITE34_BACK,
    _SITE34_ORIG8,
    _find_exec_cave,
    find_dead_data_slot,
)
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
    # v1.5.21: 全局 disp32 会漂 -> 只认形状 `cmp dword [rip+disp32],0 ; jne +7`
    anchors = []
    pos = f0
    while True:
        k = data.find(b"\x83\x3d", pos, f1)
        if k < 0:
            break
        if k + 9 <= f1 and data[k + 6] == 0x00 and data[k + 7] == 0x75 and data[k + 8] == 0x07:   # 83 3d disp32 imm8 ; jne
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
