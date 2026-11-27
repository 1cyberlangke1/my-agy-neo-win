#!/usr/bin/env python3
"""Windows 版 sites 验证 (照抄 probe_agy.compare_sites 的字节对比逻辑)。
对同一二进制 stock vs patched: resolve 全部站点, 检查每个站点 offset/patched 字节,
以及周边 stock 上下文未漂移。不消耗额度, 纯本地字节分析。

用法: python sites_diff_win.py <stock.exe> <patched.exe>
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import patch_agy_win as pw


def _word_diff(a: bytes, b: bytes) -> list[str]:
    if len(a) != len(b):
        return [f"len {len(a)}->{len(b)}"]
    return [f"{i:#x}:{x:02x}->{y:02x}" for i, (x, y) in enumerate(zip(a, b)) if x != y]


def compare(old: Path, patched: Path, context: int = 0x40) -> int:
    old_data, new_data = old.read_bytes(), patched.read_bytes()
    old_sites = {c["id"]: (off, p) for c, off, p in pw.resolve_sites(old_data)}
    # patched 已打补丁: resolve_sites 应仍能定位(幂等), patched 字节应等于当前字节
    new_sites = {c["id"]: (off, p) for c, off, p in pw.resolve_sites(new_data)}

    print(f"stock 站点数: {len(old_sites)}, patched 站点数: {len(new_sites)}")
    only_old = set(old_sites) - set(new_sites)
    only_new = set(new_sites) - set(old_sites)
    if only_old:
        print("只在 stock:", sorted(only_old))
    if only_new:
        print("只在 patched:", sorted(only_new))

    drift = 0
    for sid, (off, patch) in sorted(old_sites.items()):
        if sid not in new_sites:
            continue
        noff, npatch = new_sites[sid]
        notes = []
        if off != noff:
            notes.append(f"offset {off:#x}->{noff:#x}")
        if patch != npatch:
            notes.append(f"patched {patch.hex()}->{npatch.hex()}")
        # stock 周边上下文对比(排除补丁字节本身)
        around = lambda d: d[off - context : off] + d[off + len(patch) : off + len(patch) + context]
        if delta := _word_diff(around(old_data), around(new_data)):
            notes.append(f"周边 stock 字节漂移 {len(delta)} 处: {' '.join(delta[:8])}")
        if notes:
            drift += 1
            print(f"- {sid}: " + " | ".join(notes))
    print(f"{len(old_sites)} 站点, {drift} 处漂移(应为 0: 同版本 stock/patched 只有补丁字节不同)")
    return drift


if __name__ == "__main__":
    sys.exit(1 if compare(Path(sys.argv[1]), Path(sys.argv[2])) else 0)
