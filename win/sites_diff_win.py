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
    # 本移植有多个站点共用可执行 cave(tool_marks 字形、#47 matcher leaf、#34 cave),
    # 上下文字节会落在别的站点的补丁区间内。上游 compare_sites 假设站点互不重叠,
    # 这里改为: 比对上下文前把"所有已知站点补丁区间"清零(两侧同样处理), 只校验真正的 stock 代码未漂移。
    patch_ranges = [(off, len(p)) for off, p in old_sites.values()] + [
        (off, len(p)) for off, p in new_sites.values()
    ]

    def masked(data: bytes, lo: int, hi: int) -> bytes:
        """取 [lo,hi) 并把覆盖其内的补丁区间置零。input=数据/区间; output=可安全对比的字节。"""
        chunk = bytearray(data[lo:hi])
        for o, ln in patch_ranges:
            s, e = max(lo, o), min(hi, o + ln)
            if s < e:
                chunk[s - lo : e - lo] = b"\x00" * (e - s)
        return bytes(chunk)

    print(f"stock 站点数: {len(old_sites)}, patched 站点数: {len(new_sites)}")
    only_old = set(old_sites) - set(new_sites)
    only_new = set(new_sites) - set(old_sites)
    if only_old:
        print("只在 stock:", sorted(only_old))
    if only_new:
        print("只在 patched:", sorted(only_new))

    drift = 0
    info = []
    for sid, (off, patch) in sorted(old_sites.items()):
        if sid not in new_sites:
            continue
        noff, npatch = new_sites[sid]
        notes = []
        if off != noff:
            notes.append(f"offset {off:#x}->{noff:#x}")
        # 动态站点(桩字节里含按实际块长生成的 NOP/复用槽)在 stock 与 patched 状态下
        # 推出的 "应写字节" 可以不同, 只要 patched 文件里的实际字节 == 本次推出的字节即可。
        if patch != npatch:
            info.append(f"- {sid}: stock 推演 {len(patch)}B -> patched 推演 {len(npatch)}B(动态站点)")
        if bytes(new_data[noff : noff + len(npatch)]) != npatch:
            notes.append("patched 实际字节 != 推演字节(幂等失败)")
        # stock 周边上下文对比(排除所有站点补丁区间, 含 cave 共享区)。
        # 追加段(.agi49h)里的桩在 stock 文件中不存在, 没有可对比的 stock 代码, 跳过。
        lo, hi = off - context, off + len(patch) + context
        if 0 <= lo and hi <= len(old_data):
            if delta := _word_diff(masked(old_data, lo, hi), masked(new_data, lo, hi)):
                notes.append(f"周边 stock 字节漂移 {len(delta)} 处: {' '.join(delta[:8])}")
        if notes:
            drift += 1
            print(f"- {sid}: " + " | ".join(notes))
    for line in info:
        print("INFO " + line.lstrip("- "))
    print(f"{len(old_sites)} 站点, {drift} 处漂移(应为 0: 同版本 stock/patched 只有补丁字节不同)")
    return drift


if __name__ == "__main__":
    sys.exit(1 if compare(Path(sys.argv[1]), Path(sys.argv[2])) else 0)
