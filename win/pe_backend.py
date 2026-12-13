#!/usr/bin/env python3
"""PE/COFF + Go pclntab 后端：为 Windows 版 agy.exe 提供函数符号定位能力。

输入: Windows 版 agy.exe 的字节数据 (bytes/bytearray)
输出: 与 patch_agy.locate_target_functions 同构的 {key: (start_file_offset, end_file_offset)}
预期: 自动扫描 pclntab(不硬编码偏移)、复用上游 TARGET_SYMBOLS，使 agy/agy-neo 升级时零改动。

设计要点(低跟随成本):
  1. 本文件是新增文件，不修改上游任何 py -> git merge 上游更新零冲突。
  2. 符号表从 patch_agy 导入而非复制 -> 上游新增/改名符号自动生效。
  3. Go pclntab 通过 magic+字段合法性自动定位 -> agy 换版本不影响。
  4. 只负责"符号->文件偏移",不含任何指令编解码 -> 平台职责单一。
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import struct
import sys

_HERE = pathlib.Path(__file__).resolve().parent
# 本文件可能被 win/ 里的脚本直接 import(那时 win/ 不在 sys.path), 也可能被仓库根导入;
# 两个目录都放进去 => `import patch_agy`(上游, 在仓库根) 总能解析。
for _p in (_HERE, _HERE.parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import patch_agy

GOPCLN_MAGIC_120 = 0xFFFFFFF1

# PE 段表项: 40 字节
_SECTION_HEADER_SIZE = 40
# pcHeader 中 pclnOffset 字段相对 pclntab 起点的偏移 (Go 1.20+)
_PCLN_HEADER_FIELDS_OFF = 24
_PCLN_FUNCNAME_OFF = 32
_PCLN_PCLN_OFF = 64

_CACHE_PATH = pathlib.Path(__file__).resolve().parent / ".cache" / "win_binary_meta.json"


from typing import NamedTuple


class Section(NamedTuple):
    """PE 段信息。input=构造参数; output=具名字段; 预期=供 RVA->文件偏移换算。"""

    name: str
    va: int          # 相对 IMAGE_BASE 的 RVA
    vsize: int
    raw_ptr: int     # 文件中的原始字节偏移
    raw_size: int


def _load_cache() -> dict:
    """读元数据缓存。input=无; output=dict; 预期=缓存损坏时返回空结构,不影响主流程。"""
    try:
        if _CACHE_PATH.exists():
            return json.loads(_CACHE_PATH.read_text())
    except Exception:
        pass
    return {"pclntab": {}}


def _save_cache(cache: dict) -> None:
    """写元数据缓存。input=dict; output=无; 预期=原子替换,失败静默忽略。"""
    try:
        _CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = _CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(cache, indent=2) + "\n")
        tmp.replace(_CACHE_PATH)
    except Exception:
        pass


def parse_pe_sections(data: bytes | bytearray) -> list[Section]:
    """解析 PE32+ 段表。input=PE 字节; output=Section 列表; 预期=识别 .text/.rdata 等,失败抛 RuntimeError。"""
    if len(data) < 0x40 or bytes(data[:2]) != b"MZ":
        raise RuntimeError("不是有效的 PE 文件(缺 MZ 头)")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if bytes(data[pe_off : pe_off + 4]) != b"PE\0\0":
        raise RuntimeError("不是有效的 PE 文件(缺 PE 签名)")
    coff = pe_off + 4
    _machine, nsec, _ts, _symptr, _nsyms, size_opt, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    magic = struct.unpack_from("<H", data, coff + 20)[0]
    if magic != 0x20B:
        raise RuntimeError(f"仅支持 PE32+ (magic=0x20b),实际 {hex(magic)}")
    sec_tab = coff + 20 + size_opt
    sections: list[Section] = []
    for i in range(nsec):
        p = sec_tab + i * _SECTION_HEADER_SIZE
        name = bytes(data[p : p + 8]).rstrip(b"\0").decode("ascii", "replace")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, p + 8)
        sections.append(Section(name, va, vsize, raw_ptr, raw_size))
    return sections


def file_off_to_rva(sections: list[Section], off: int) -> int | None:
    """文件偏移 -> RVA。input=段表+文件偏移; output=RVA 或 None; 预期=定位 pclntab 所在 RVA。"""
    for s in sections:
        if s.raw_ptr <= off < s.raw_ptr + s.raw_size:
            return s.va + (off - s.raw_ptr)
    return None


def rva_to_file_off(sections: list[Section], rva: int) -> int | None:
    """RVA -> 文件偏移。input=段表+RVA; output=文件偏移或 None; 预期=函数 entry 换算回文件位置。

    段尾判定取 max(vsize, raw_size): PE 里 raw_size 才是文件真实字节数, google_i 这类
    段的 vsize(0x119) 小于 raw_size(0x200), 只按 vsize 会把段尾可执行 cave 误判成无字节。
    """
    for s in sections:
        if s.va <= rva < s.va + max(s.vsize, s.raw_size):
            return s.raw_ptr + (rva - s.va)
    return None


def find_pclntab(data: bytes | bytearray, sections: list[Section]) -> int:
    """自动扫描 Go pclntab。input=PE 字节+段表; output=pclntab 文件偏移; 预期=靠 magic+字段合法性识别,不硬编码。"""
    # 只在代码/只读段范围内扫描,避免命中数据段里的伪 magic
    ranges = [(s.raw_ptr, s.raw_ptr + s.raw_size) for s in sections if s.name in (".rdata", ".text", "google_i")]
    best: int | None = None
    for lo, hi in ranges:
        pos = lo
        while True:
            idx = data.find(struct.pack("<I", GOPCLN_MAGIC_120), pos, hi)
            if idx == -1:
                break
            pos = idx + 1
            if idx + 72 > hi:
                continue
            min_lc, ptr_size = data[idx + 6], data[idx + 7]
            nfunc, nfiles = struct.unpack_from("<QQ", data, idx + 8)
            text_start, funcname_off = struct.unpack_from("<QQ", data, idx + 24)
            pcln_off = struct.unpack_from("<Q", data, idx + _PCLN_PCLN_OFF)[0]
            # 合法性: minLC=1/4, ptrSize=8, nfunc 合理, 各偏移落在文件内
            if not (min_lc in (1, 4) and ptr_size == 8 and 0 < nfunc < 1_000_000):
                continue
            if funcname_off >= len(data) or pcln_off >= len(data):
                continue
            # textStart 为 0(Go external linker 常见)或落在合法段内即可; 兼容绝对地址写法
            if text_start != 0 and (
                rva_to_file_off(sections, text_start) is None
                and rva_to_file_off(sections, text_start - 0x140000000) is None
            ):
                continue
            best = idx
            break
        if best is not None:
            break
    if best is None:
        raise RuntimeError("未在 PE 中找到合法的 Go pclntab (magic=0xfffffff1)")
    return best


def locate_target_functions_pe(data: bytes | bytearray) -> dict[str, tuple[int, int]]:
    """定位全部目标符号。input=PE 字节; output={key:(start_off,end_off)}; 预期=接口与上游 locate_target_functions 完全一致。"""
    sym_sig = hashlib.blake2b(
        repr(sorted((*patch_agy.TARGET_SYMBOLS.items(), *patch_agy.OPTIONAL_SYMBOLS.items()))).encode(),
        digest_size=4,
    ).hexdigest()
    hdr_key = f"{len(data)}:{hashlib.blake2b(bytes(data[:4096]), digest_size=8).hexdigest()}:{sym_sig}"
    all_keys = set(patch_agy.TARGET_SYMBOLS) | set(patch_agy.OPTIONAL_SYMBOLS)
    cache = _load_cache()
    cached = cache.get("pclntab", {}).get(hdr_key)
    if isinstance(cached, dict) and set(cached) == all_keys:
        result = {k: tuple(v) for k, v in cached.items() if v is not None}
        if "pendingLineView" not in result and "pendingLineLayout" in result:
            result["pendingLineView"] = result["pendingLineLayout"]
        if "isMonitorEnabled" not in result and "isMonitorEnabledCore" in result:
            result["isMonitorEnabled"] = result["isMonitorEnabledCore"]
        return result

    sections = parse_pe_sections(data)
    pcln = find_pclntab(data, sections)
    nfunc = struct.unpack_from("<Q", data, pcln + 8)[0]
    funcname_base = pcln + struct.unpack_from("<Q", data, pcln + _PCLN_FUNCNAME_OFF)[0]
    functab_base = pcln + struct.unpack_from("<Q", data, pcln + _PCLN_PCLN_OFF)[0]
    text_start = struct.unpack_from("<Q", data, pcln + 24)[0]
    # 坑: Go external linker 下 textStart=0, entry_off 实际相对 .text 段 VA(0x1000),
    # 即 file_off = .text.raw_ptr + entry_off。若 textStart 非 0 则按其 RVA 换算。
    text_file_base = (
        rva_to_file_off(sections, text_start)
        if text_start
        else next((s.raw_ptr for s in sections if s.name == ".text"), None)
    )
    if text_file_base is None:
        raise RuntimeError("无法定位 .text 段文件基址")

    reverse_map = {
        sym.encode("utf-8"): key
        for key, sym in (*patch_agy.TARGET_SYMBOLS.items(), *patch_agy.OPTIONAL_SYMBOLS.items())
    }
    found: dict[str, tuple[int, int]] = {}
    for i in range(nfunc):
        entry_off, fdata_off = struct.unpack_from("<II", data, functab_base + i * 8)
        name_rel = struct.unpack_from("<i", data, functab_base + fdata_off + 4)[0]
        name_start = funcname_base + name_rel
        name_end = data.find(b"\0", name_start)
        key = reverse_map.get(bytes(data[name_start:name_end]))
        if key is not None:
            next_entry = struct.unpack_from("<I", data, functab_base + (i + 1) * 8)[0]
            found[key] = (text_file_base + entry_off, text_file_base + next_entry)
            if len(found) == len(reverse_map):
                break

    missing = set(patch_agy.TARGET_SYMBOLS) - set(found)
    # v1.5.27 把 modelutils.SubagentModelsFromAvailableModels 改成小写方法
    # modelutils.subagentModelsFromAvailableModels; 按等价符号补位(幂等, 旧版不走这条)。
    if "subagentModelsFromAvailable" in missing:
        _alt = locate_symbols_pe(data, {"modelutils.subagentModelsFromAvailableModels"})
        if "modelutils.subagentModelsFromAvailableModels" in _alt:
            found["subagentModelsFromAvailable"] = _alt["modelutils.subagentModelsFromAvailableModels"]
            missing.discard("subagentModelsFromAvailable")
    if missing:
        raise RuntimeError(f"Windows 版缺失目标符号: {sorted(missing)}")
    # v1.5.19+ 上游把 pendingLineView 重构成 pendingLineLayout(6 寄存器返回 + scroll indicator)。
    # Windows 站点/resolver 仍以 pendingLineView 为 key; 旧版缺失时别名到新符号,
    # 让同一套站点在 v1.5.18(pendingLineView) 与 v1.5.19+(pendingLineLayout) 上都能定位。
    if "pendingLineView" not in found and "pendingLineLayout" in found:
        found["pendingLineView"] = found["pendingLineLayout"]
    # v1.5.24 把 agent_monitoring.isMonitorEnabled 挪到 monitors/go/core.isMonitorEnabled;
    # sites_win.json 里的站点仍用旧名字, 这里做等价别名(幂等)。
    if "isMonitorEnabled" not in found and "isMonitorEnabledCore" in found:
        found["isMonitorEnabled"] = found["isMonitorEnabledCore"]
    cache.setdefault("pclntab", {})[hdr_key] = {
        k: (list(found[k]) if k in found else None) for k in all_keys
    }
    _save_cache(cache)
    return found


def locate_symbols_pe(data: bytes | bytearray, short_names: set[str]) -> dict[str, tuple[int, int]]:
    """按短名定位任意 Go 函数(不限于 TARGET_SYMBOLS)。
    input=PE 字节 + 短名集合(如 "lipgloss.(*Style).set"); output={短名:(start_off,end_off)};
    预期=只返回命中的名字, 未命中不报错(由调用方决定是否必须存在)。
    """
    sections = parse_pe_sections(data)
    pcln = find_pclntab(data, sections)
    nfunc = struct.unpack_from("<Q", data, pcln + 8)[0]
    funcname_base = pcln + struct.unpack_from("<Q", data, pcln + _PCLN_FUNCNAME_OFF)[0]
    functab_base = pcln + struct.unpack_from("<Q", data, pcln + _PCLN_PCLN_OFF)[0]
    text_start = struct.unpack_from("<Q", data, pcln + 24)[0]
    text_file_base = (
        rva_to_file_off(sections, text_start)
        if text_start
        else next(s.raw_ptr for s in sections if s.name == ".text")
    )
    found: dict[str, tuple[int, int]] = {}
    for i in range(nfunc):
        entry_off, fdata_off = struct.unpack_from("<II", data, functab_base + i * 8)
        name_rel = struct.unpack_from("<i", data, functab_base + fdata_off + 4)[0]
        name_start = funcname_base + name_rel
        name_end = data.find(b"\0", name_start)
        short = bytes(data[name_start:name_end]).decode("utf-8", "replace").split("/")[-1]
        if short not in short_names or short in found:
            continue
        next_entry = struct.unpack_from("<I", data, functab_base + (i + 1) * 8)[0]
        found[short] = (text_file_base + entry_off, text_file_base + next_entry)
        if len(found) == len(short_names):
            break
    return found


if __name__ == "__main__":
    import sys

    path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Users\35317\AppData\Local\agy\bin\agy.exe"
    blob = open(path, "rb").read()
    secs = parse_pe_sections(blob)
    print("SECTIONS", [(s.name, hex(s.va), hex(s.raw_ptr)) for s in secs])
    print("PCLN", hex(find_pclntab(blob, secs)))
    loc = locate_target_functions_pe(blob)
    print("LOCATED", len(loc), "/", len(patch_agy.TARGET_SYMBOLS))
    for k in ("isMonitorEnabled", "BuildStatusLineData", "getMaxTokensForStep", "stepToMessage"):
        print(f"  {k}: {loc.get(k)}")
