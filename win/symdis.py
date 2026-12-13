#!/usr/bin/env python3
"""符号化 x86-64 反汇编器: 把 call/jmp 目标映射回 Go 函数名。

输入: agy.exe + 符号名/地址
输出: 带符号标注的反汇编
预期: 啃复杂 resolver 时看清调用链(concatstring/strings.Replace/Reflect 等)。

用法: python symdis.py --func <符号key子串>
      python symdis.py --addr <file offset hex> --len <字节数>
"""
from __future__ import annotations

import argparse
import struct
import sys

import pe_backend
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

PATH = r"C:\Users\35317\AppData\Local\agy\bin\agy.exe"

# --binary 覆盖默认路径(分析沙箱副本时必须用, 否则读到的是安装版)
if "--binary" in sys.argv:
    _i = sys.argv.index("--binary")
    PATH = sys.argv[_i + 1]
    del sys.argv[_i:_i + 2]

# 模块级全局: 由 _init() 填充(不在 import 时读文件, 好让 CLI 把错误转成人话)。
data = secs = pcln = None
nfunc = fnb = ftb = tfb = tend = 0
md = None
syms: list[tuple[int, str]] = []
starts: list[int] = []


def _init(path: str) -> None:
    """读二进制 + 建符号表。input=exe 路径; output=填充全局; 预期=坏文件抛异常由 __main__ 报人话。"""
    global data, secs, pcln, nfunc, fnb, ftb, tfb, tend, md, syms, starts
    data = open(path, "rb").read()
    secs = pe_backend.parse_pe_sections(data)
    pcln = pe_backend.find_pclntab(data, secs)
    nfunc = struct.unpack_from("<Q", data, pcln + 8)[0]
    tS, fO, _, _, _, pclnO = struct.unpack_from("<QQQQQQ", data, pcln + 24)
    fnb = pcln + fO
    ftb = pcln + pclnO
    ts = next(s for s in secs if s.name == ".text")
    tfb = ts.raw_ptr if tS == 0 else pe_backend.rva_to_file_off(secs, tS)
    tend = tfb + ts.raw_size
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    def fname(fo):
        no = struct.unpack_from("<i", data, ftb + fo + 4)[0]
        ns = fnb + no
        return data[ns:data.find(b"\0", ns)].decode("utf-8", "replace")

    syms = []
    for i in range(nfunc):
        entry, fdata = struct.unpack_from("<II", data, ftb + i * 8)
        try:
            syms.append((tfb + entry, fname(fdata)))
        except Exception:
            pass
    syms.sort()
    starts = [s for s, _ in syms]


def sym_at(off):
    """找 off 所属函数名。"""
    import bisect
    i = bisect.bisect_right(starts, off) - 1
    return syms[i][1] if i >= 0 else "?"


def sym_exact(off):
    """精确匹配函数起点。"""
    import bisect
    i = bisect.bisect_left(starts, off)
    return syms[i][1] if i < len(syms) and syms[i][0] == off else None


def dump(st, en):
    for ins in md.disasm(data[st:en], st):
        line = f"  +{ins.address-st:#x} {ins.address:#x}: {ins.bytes.hex():<20} {ins.mnemonic:<7} {ins.op_str}"
        # 符号化 call/jmp rel32 目标
        if ins.mnemonic in ("call", "jmp") and ins.operands and ins.operands[0].type == X86_OP_IMM:
            tgt = ins.operands[0].imm
            nm = sym_exact(tgt) or sym_at(tgt)
            line += f"  ; {nm}"
        print(line)


def main():
    _init(PATH)
    ap = argparse.ArgumentParser()
    ap.add_argument("--func", help="符号名子串(模糊匹配)")
    ap.add_argument("--addr", help="file offset hex")
    ap.add_argument("--len", type=lambda x: int(x, 0), default=0x800)
    a = ap.parse_args()
    if a.func:
        matches = [(s, n) for s, n in syms if a.func.lower() in n.lower()]
        print(f"匹配 {len(matches)} 个符号:")
        for s, n in matches[:15]:
            # 找边界
            import bisect
            i = bisect.bisect_right(starts, s) - 1
            en = syms[i + 1][0] if i + 1 < len(syms) else tend
            print(f"\n=== {n} @ {s:#x}..{en:#x} size={en-s} ===")
            dump(s, min(en, s + a.len))
    elif a.addr:
        st = int(a.addr, 0)
        print(f"=== @{st:#x} ({sym_at(st)}) len={a.len:#x} ===")
        dump(st, st + a.len)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:  # CLI 边界: 坏文件/缺 pclntab 报人话, 不吐 traceback
        print(f"不可用: {exc}", file=sys.stderr)
        raise SystemExit(1)
