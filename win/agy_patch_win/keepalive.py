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
    find_keepalive_data_slots,
    _BSL_FIELD_READ_DELTA,
    _BSL_FIELD_READ_STOCK,
    _BSL_HOOK_DELTA,
    _BSL_HOOK_STOCK,
    _ENV_NAME,
    _FIELD_NAME,
    _FIELD_TAG,
    _GO_UNIX_TO_INTERNAL,
    _GO_WALL_TO_INTERNAL,
    _HOOKS,
    _IMAGE_BASE,
    _K2_HEAD,
    _K2_MAGIC,
    _K2_STOCK,
    _K2_STUB_LEN,
    _K2_STUB_DELTA,
    _K3_HEAD,
    _K3_NOP_MAGIC,
    _KP_BODY_LEN,
    _KP_BODY_OFF,
    _KP_CALL_OFF,
    _KP_DONE_OFF,
    _X64Block,
    _calls_to,
    _find_fn_padding,
    _ensure_leaf_section,
    _KGM_STUB_DELTA,
    _KGM_STUB_LEN,
    _KSX_STUB_DELTA,
    _KSX_STUB_LEN,
    _go_struct_type,
    _go_types_base,
)
def _leaf_magic_offset(data: bytes, magic: bytes) -> int:
    """在 .agi49h 追加段内找 magic。input=PE字节+magic; output=文件偏移或-1; 预期=stock 无段返回-1, 防止误命中原数据。"""
    secs = pe_backend.parse_pe_sections(data)
    leaf = next((s for s in secs if s.name == ".agi49h"), None)
    if leaf is None:
        return -1
    return data.find(magic, leaf.raw_ptr, leaf.raw_ptr + leaf.raw_size)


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
    hash_rva, _val_rva = find_keepalive_data_slots(data)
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
    blk.lea(10, hash_rva)                          # lea r10,[rip+g_hash]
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
    blk.lea(10, hash_rva)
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

    # keepAlivePings 函数体 stock: 仅两处 `lea rbx,[rip+X]` 的 disp 随版本漂移(串地址),
    # 其余字节稳定; 按模板比对时把两处 disp 视作通配, 再把实际 stock 交给 _mk。
    _kai_stock_tpl = bytes.fromhex(
        "4885c0742748895c24304889442428488b50504889d8488d1da5620501b91e000000ffd2"
        "0f1f400084c0750431c0c9c3488b542428488b5230488b442430488d1d65490701b92100"
        "0000ffd2c9c3")
    _kai_actual = bytes(data[kp_body_fo : kp_body_fo + len(_kai_stock_tpl)])
    _disp_ranges = ((0x19, 0x1D), (0x41, 0x45))
    _shape_ok = all(
        _kai_actual[i] == _kai_stock_tpl[i]
        for i in range(len(_kai_stock_tpl))
        if not any(a <= i < b for a, b in _disp_ranges)
    )
    if not _shape_ok and _kai_actual != body:
        raise PatchError(
            f"[keepalive_pings_env] 函数体模板不符@{hex(kp_body_fo)}: 实际 {_kai_actual.hex()}"
        )
    _mk("keepalive_pings_env",
        "modelapiccpa.keepAlivePings -> 读 AGY_CACHE_MAX_TOUCHES(默认 4, 0 禁用)",
        kp_body_fo, _kai_actual, body)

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
        bytes.fromhex("31f69090909090"))

    return sites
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
        and (data[k + 3] == 0x75 or data[k + 3] == 0xE9)
    ]
    if len(guards) != 1:
        raise PatchError(f"[#2] test rax,rax 守卫 {len(guards)} 处(期望1): {[hex(g) for g in guards]}")
    guard_fo = guards[0] + 3                          # 分支指令起点
    reg_fo = guard_fo + 2                             # 6 字节回退段起点(=原 xor 序列)
    # 桩已搬到 .agi49h(文件尾); magic 只有 3B, 全文件搜会撞一堆假阳性 -> 按重定向目标反查
    _leaf = next((s for s in secs if s.name == ".agi49h"), None)
    if data[reg_fo] == 0xE9:
        # 已补丁: 回退段被 jmp 覆盖(守卫的 jne 仍在, 只改它落下来的路径)
        jmp_rel = struct.unpack_from("<i", data, reg_fo + 1)[0]
        stub_rva = rva(reg_fo) + 5 + jmp_rel
        stub_fo = pe_backend.rva_to_file_off(secs, stub_rva)
        if stub_fo is None:
            raise PatchError("[#2] 重定向目标不可解析")
        if bytes(data[stub_fo + _K2_STUB_LEN : stub_fo + _K2_STUB_LEN + len(_K2_MAGIC)]) != _K2_MAGIC:
            raise PatchError("[#2] 重定向目标处没有 stub magic")
    else:
        if not (
            bytes(data[reg_fo : reg_fo + len(_K2_STOCK)]) == _K2_STOCK
            and data[reg_fo + len(_K2_STOCK)] in (0xEB, 0xE9)
        ):
            raise PatchError(f"[#2] 回退段字节异常: {data[reg_fo:reg_fo + 6].hex()}")
        if _leaf is not None:
            _fo = _leaf.raw_ptr + _K2_STUB_DELTA
            if bytes(data[_fo + _K2_STUB_LEN : _fo + _K2_STUB_LEN + len(_K2_MAGIC)]) == _K2_MAGIC:
                raise PatchError("[#2] 未重定向却存在 stub magic")
        # v1.5.30 起 Generate 尾部 INT3 填充不足 20B -> 桩落 .agi49h 追加段
        stub_fo, stub_rva = _slot_cave_fo(data, _K2_STUB_DELTA, _K2_STUB_LEN + len(_K2_MAGIC), _K2_MAGIC)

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


_KGM_MAGIC = b"KGM1"
_KSX_MAGIC = b"KSX1"


def _slot_cave_fo(data: bytes, delta: int, length: int, head: bytes) -> tuple[int, int]:
    """尾洞基址 + delta 取一个 slot(预算分层); 落点必须是 INT3 或本组已写入的 stub。"""
    # v1.5.21: 尾部 CC 洞只剩 58B -> 桩统一落 .agi49h 追加段(delta 为段内偏移)
    leaf_raw, _leaf_va, _leaf_hdr = _ensure_leaf_section(data)
    fo = leaf_raw + delta
    cur = bytes(data[fo:fo + length])
    if not cur.startswith(head) and any(b not in (0xCC, 0x00) for b in cur):
        raise PatchError(f"[#3a2] 尾洞 +0x{delta:x} 被占用: {cur[:16].hex()}")
    return fo, _leaf_va + delta   # (文件偏移, RVA): .agi49h 在 stock 里还不存在, 不能用 file_off_to_rva


def _resolve_keepalive_gateway_models(data: bytes, funcs: dict[str, tuple[int, int]]) -> list[tuple[dict, int, bytes]]:
    """#3a2/#3a3(上游 0f78ecf): 自定义网关占位模型不发保活; stopLocked 未命中出口也清遥测。

    input=PE 字节 + 符号表; output=[(站点配置, 文件偏移, 补丁字节)]; 预期=幂等, 结构不符报错。

    #3a2 占位模型(GPT/Devin)的 max_output_tokens 必须 >=16, 而 Gemini 保活是
         `maxOutputTokens:1` 的触摸 => beforeRequest 里模型枚举落在占位区就跳过。
         枚举区来由: buildResponseFromAdminModelList 的 `and ecx,0x1f` + `add ecx,imm32`;
         v1.5.20 实测基址 0x536、宽度 32。守卫: `mov r8,[rsp+0x118]; test r8,r8; jle`;
         请求对象 [rsp+0x110], 模型枚举在该对象 [0]。
    #3a3 stopLocked 未命中出口也只有 leave;ret, 但上游要它在未命中时也清残留遥测;
         这里把 `test bl,bl; je miss` 所在 5B 改成一跳: 命中补回 mov rsi,[rax] 回原流程,
         未命中则清遥测后 leave;ret。
    """
    secs = pe_backend.parse_pe_sections(data)
    rva = lambda fo: pe_backend.file_off_to_rva(secs, fo)
    _, val_rva = find_keepalive_data_slots(data)
    for sym in ("buildResponseFromAdminModelList", "keepAlivesBeforeRequest", "keepAlivesStopLocked"):
        if sym not in funcs:
            raise PatchError(f"[#3a2] 缺少符号 {sym}")
    ts = next(s for s in secs if s.name == ".text")
    sites: list[tuple[dict, int, bytes]] = []

    # ---- #3a2 ----
    admin_lo, admin_hi = funcs["buildResponseFromAdminModelList"]
    bases = [
        struct.unpack_from("<I", data, k + 5)[0]
        for k in range(admin_lo, admin_hi - 9)
        if bytes(data[k:k + 3]) == b"\x83\xe1\x1f" and bytes(data[k + 3:k + 5]) == b"\x81\xc1"
    ]
    if len(bases) != 1:
        raise PatchError(f"[#3a2] 占位枚举区 {len(bases)} 处(期望1)")
    ph_base = bases[0]

    brq_lo, brq_hi = funcs["keepAlivesBeforeRequest"]
    hdr = bytes.fromhex("4c8b84241801000066904d85c07e")

    def build_guard(cave_rva: int, stop_rva: int, cont_rva: int) -> bytes:
        c = bytearray(bytes.fromhex("4c8b842418010000"))            # mov r8,[rsp+0x118]
        c += bytes.fromhex("4d85c0")                                # test r8,r8
        c += bytes([0x7E, 0x1D])                                    # jle stop(0x2a)
        c += bytes.fromhex("4c8b9c2410010000")                      # mov r11,[rsp+0x110]
        c += bytes.fromhex("4d85db")                                # test r11,r11
        c += bytes([0x74, 0x15])                                    # je cont(0x2f)
        c += bytes.fromhex("458b1b")                                # mov r11d,[r11]
        c += bytes.fromhex("4181eb") + struct.pack("<I", ph_base)   # sub r11d, base
        c += bytes.fromhex("4183fb20")                              # cmp r11d, 0x20
        c += bytes([0x73, 0x05])                                    # jae cont(0x2f)
        c += b"\xe9" + struct.pack("<i", stop_rva - (cave_rva + 0x2F))
        c += b"\xe9" + struct.pack("<i", cont_rva - (cave_rva + 0x34))
        return bytes(c)

    guard_len = len(build_guard(0, 0, 0))
    hits = [k for k in range(brq_lo, brq_hi - len(hdr)) if bytes(data[k:k + len(hdr)]) == hdr]
    # v1.5.21 起桩搬进 .agi49h(追加在文件尾), 不再在 .text 里 -> 从 .text 起搜到 EOF
    magic_at = _leaf_magic_offset(data, _KGM_MAGIC)
    if hits:
        if len(hits) != 1:
            raise PatchError(f"[#3a2] maxPings 守卫 {len(hits)} 处")
        site = hits[0]
        jle_at = site + 0x0D
        stop_fo = jle_at + 2 + struct.unpack_from("<b", data, jle_at + 1)[0]
        cont_fo = site + 15
        cave_fo, cave_rva = _slot_cave_fo(data, _KGM_STUB_DELTA, guard_len + len(_KGM_MAGIC),
                                          bytes.fromhex("4c8b842418010000"))
        sites.append(({"id": "keepalive_gateway_models_stub", "domain": "cache-keepalive",
                       "note": "#3a2 stub: maxPings<=0 或模型枚举落在占位区(0x%x..0x%x) -> 跳过保活"
                               % (ph_base, ph_base + 0x1F)},
                      cave_fo, build_guard(cave_rva, rva(stop_fo), rva(cont_fo)) + _KGM_MAGIC))
        sites.append(({"id": "keepalive_gateway_models_guard", "domain": "cache-keepalive",
                       "note": "#3a2 beforeRequest -> 自定义网关占位模型不注册保活(上游 0f78ecf)"},
                      site, x64codec.jmp_rel32(_IMAGE_BASE + rva(site), _IMAGE_BASE + cave_rva) + b"\x90" * 10))
    else:
        if magic_at < 0:
            raise PatchError("[#3a2] 已补丁但找不到 KGM1")
        cave_fo = magic_at - guard_len
        cave_rva = rva(cave_fo)
        cands = [k for k in range(brq_lo, brq_hi - 5)
                 if data[k] == 0xE9 and rva(k) + 5 + struct.unpack_from("<i", data, k + 1)[0] == cave_rva]
        if len(cands) != 1:
            raise PatchError(f"[#3a2] 已补丁形态下重定向 {len(cands)} 处")
        sites.append(({"id": "keepalive_gateway_models_stub", "domain": "cache-keepalive",
                       "note": "#3a2 stub"}, cave_fo,
                      bytes(data[cave_fo:cave_fo + guard_len + len(_KGM_MAGIC)])))
        sites.append(({"id": "keepalive_gateway_models_guard", "domain": "cache-keepalive",
                       "note": "#3a2 guard"}, cands[0], bytes(data[cands[0]:cands[0] + 15])))

    # ---- #3a3 ----
    sl_lo, sl_hi = funcs["keepAlivesStopLocked"]

    def build_miss(cave_rva: int, hit_cont_rva: int) -> bytes:
        c = bytearray(bytes.fromhex("84db"))                     # test bl,bl
        c += bytes([0x74, 0x08])                                 # je miss(0x0c)
        c += bytes.fromhex("488b30")                             # mov rsi,[rax]
        c += b"\xe9" + struct.pack("<i", hit_cont_rva - (cave_rva + 0x0C))
        c += bytes.fromhex("488d05") + struct.pack("<i", val_rva - (cave_rva + 0x13))
        c += bytes.fromhex("48c70000000000")                     # mov qword [rax],0
        c += bytes.fromhex("c9c3")                               # leave; ret
        return bytes(c)

    miss_len = len(build_miss(0, 0))
    # v1.5.21 起桩在 .agi49h(文件尾), 同 #3a2: 从 .text 起搜到 EOF
    smagic = _leaf_magic_offset(data, _KSX_MAGIC)
    if smagic >= 0:
        cave_fo = smagic - miss_len
        cave_rva = rva(cave_fo)
        cands = [k for k in range(sl_lo, sl_hi - 5)
                 if data[k] == 0xE9 and rva(k) + 5 + struct.unpack_from("<i", data, k + 1)[0] == cave_rva]
        if len(cands) != 1:
            raise PatchError(f"[#3a3] 已补丁形态下未命中跳转 {len(cands)} 处")
        sites.append(({"id": "keepalive_stop_miss_stub", "domain": "cache-keepalive",
                       "note": "#3a3 未命中出口清理桩"}, cave_fo,
                      bytes(data[cave_fo:cave_fo + miss_len + len(_KSX_MAGIC)])))
        sites.append(({"id": "keepalive_stop_miss_clear", "domain": "cache-keepalive",
                       "note": "#3a3 stopLocked 未命中出口 -> 清遥测"}, cands[0],
                      bytes(data[cands[0]:cands[0] + 5])))
        return sites

    miss_hits = []
    for k in range(sl_lo, sl_hi - 6):
        if bytes(data[k:k + 3]) != bytes.fromhex("84db74"):
            continue
        tgt = k + 4 + struct.unpack_from("<b", data, k + 3)[0]
        if bytes(data[tgt:tgt + 2]) == bytes.fromhex("c9c3"):
            miss_hits.append((k, tgt))
    if len(miss_hits) != 1:
        raise PatchError(f"[#3a3] stopLocked 未命中分支 {len(miss_hits)} 处(期望1)")
    miss_fo, _t = miss_hits[0]
    if bytes(data[miss_fo + 4:miss_fo + 7]) != bytes.fromhex("488b30"):
        raise PatchError(f"[#3a3] 未命中分支后不是 mov rsi,[rax]: {data[miss_fo:miss_fo + 8].hex()}")
    cave_fo, cave_rva = _slot_cave_fo(data, _KSX_STUB_DELTA, miss_len + len(_KSX_MAGIC), bytes.fromhex("84db74"))
    sites.append(({"id": "keepalive_stop_miss_stub", "domain": "cache-keepalive",
                   "note": "#3a3 未命中出口清理桩: 未命中则清遥测 + leave;ret"},
                  cave_fo, build_miss(cave_rva, rva(miss_fo + 7)) + _KSX_MAGIC))
    sites.append(({"id": "keepalive_stop_miss_clear", "domain": "cache-keepalive",
                   "note": "#3a3 stopLocked 未命中出口 -> 清残留保活遥测(上游 0f78ecf)"},
                  miss_fo, b"\xe9" + struct.pack("<i", cave_rva - (rva(miss_fo) + 5))))
    return sites
