#!/usr/bin/env python3
"""x86-64 相对跳转/调用指令编码器 —— 困难批次补丁的基础设施。

输入: 源地址 + 目标地址(均为 RVA 或统一地址空间) + 隧道长度
输出: 机器码 bytes
预期: 生成 E9(near jmp)/E8(call)/0F 8x(jcc)/EB(short jmp) 及 NOP 填充,
      并用 capstone 反汇编自测目标正确, 避免手工算 disp 出错。

为什么单独成文件: 上游 patch_agy.py 的 encode_b/encode_bl 是 ARM64,
  Windows 版需要 x86-64 等价物; 放新增文件保持 merge 零冲突。
"""
from __future__ import annotations

import struct


def rel32(opcode: bytes, src: int, dst: int) -> bytes:
    """生成 rel32 相对转移(E9/E8/0F8x)。input=操作码/源RVA/目标RVA; output=机器码。
    预期=disp=dst-(src+len(opcode)+4), 小端有符号32位; 越界抛 ValueError。
    """
    disp = dst - (src + len(opcode) + 4)
    if not -(1 << 31) <= disp < (1 << 31):
        raise ValueError(f"rel32 目标越界: src={src:#x} dst={dst:#x} disp={disp:#x}")
    return opcode + struct.pack("<i", disp)


def jmp_rel32(src: int, dst: int) -> bytes:
    """E9 near jmp rel32(5B)。"""
    return rel32(b"\xe9", src, dst)


def call_rel32(src: int, dst: int) -> bytes:
    """E8 near call rel32(5B)。"""
    return rel32(b"\xe8", src, dst)


_JCC = {  # 0F 8x 条件码
    "o": 0x0, "no": 0x1, "b": 0x2, "c": 0x2, "nae": 0x2,
    "ae": 0x3, "nb": 0x3, "nc": 0x3, "e": 0x4, "z": 0x4,
    "ne": 0x5, "nz": 0x5, "be": 0x6, "na": 0x6, "a": 0x7, "nbe": 0x7,
    "s": 0x8, "ns": 0x9, "p": 0xA, "pe": 0xA, "np": 0xB, "po": 0xB,
    "l": 0xC, "nge": 0xC, "ge": 0xD, "nl": 0xD, "le": 0xE, "ng": 0xE,
    "g": 0xF, "nle": 0xF,
}


def jcc_rel32(cond: str, src: int, dst: int) -> bytes:
    """0F 8x near jcc rel32(6B)。cond 用 Intel 助记符(如 'e'/'ne'/'g')。"""
    if cond not in _JCC:
        raise ValueError(f"未知条件码: {cond}")
    return rel32(b"\x0f" + bytes([0x80 + _JCC[cond]]), src, dst)


def jmp_short(src: int, dst: int) -> bytes:
    """EB short jmp rel8(2B), 范围 -128..127。"""
    disp = dst - (src + 2)
    if not -128 <= disp < 128:
        raise ValueError(f"short jmp 目标越界: disp={disp}")
    return b"\xeb" + struct.pack("<b", disp)


def nop(n: int) -> bytes:
    """生成 n 字节多字节 NOP 填充(0x90 或 0F 1F 序列)。"""
    out = bytearray()
    table = {1: b"\x90", 2: b"\x66\x90", 3: b"\x0f\x1f\x00",
             4: b"\x0f\x1f\x40\x00", 5: b"\x0f\x1f\x44\x00\x00",
             6: b"\x66\x0f\x1f\x44\x00\x00", 7: b"\x0f\x1f\x80\x00\x00\x00\x00",
             8: b"\x0f\x1f\x84\x00\x00\x00\x00\x00", 9: b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00"}
    while n > 0:
        k = min(n, 9)
        out += table[k]
        n -= k
    return bytes(out)


def selftest() -> None:
    """自测: 用 capstone 反汇编生成的转移, 确认目标正确。"""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    cases = [
        ("jmp", jmp_rel32(0x1000, 0x2000), 0x1000, 0x2000),
        ("call", call_rel32(0x1000, 0x900), 0x1000, 0x900),
        ("je", jcc_rel32("e", 0x1000, 0x1100), 0x1000, 0x1100),
        ("jne", jcc_rel32("ne", 0x1000, 0x800), 0x1000, 0x800),
        ("short", jmp_short(0x1000, 0x1050), 0x1000, 0x1050),
    ]
    for name, code, src, dst in cases:
        ins = next(md.disasm(code, src))
        actual = src + ins.size + int(ins.op_str, 16) - src  # op_str 是绝对地址
        target = int(ins.op_str, 16)
        ok = target == dst
        print(f"  {'OK' if ok else 'FAIL'} {name}: {code.hex()} -> {target:#x} (期望 {dst:#x})")
        assert ok
    print("x64codec 自测全绿")


if __name__ == "__main__":
    selftest()
