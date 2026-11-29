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
    _X64Block,
    _find_exec_cave,
)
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
