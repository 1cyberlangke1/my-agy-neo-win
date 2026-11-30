from __future__ import annotations
import argparse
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
    BACKUP_SUFFIX,
    DEFAULT_BINARY,
    PatchError,
    SHAPES_PATH,
    site_shapes,
)
from .registry import resolve_sites
def check_site(data: bytes, cfg: dict, off: int, patch: bytes) -> str:
    """判断站点状态。input=数据/配置/偏移/补丁; output=状态字符串; 预期=patched/unpatched。"""
    current = bytes(data[off : off + len(patch)])
    return "patched" if current == patch else "unpatched"


def read_binary(path: pathlib.Path) -> bytes:
    """读二进制。input=路径; output=字节; 预期=文件不存在给人话错误。"""
    if not path.exists():
        raise PatchError(f"找不到 agy 二进制: {path}")
    return path.read_bytes()


def cmd_status(path: pathlib.Path) -> int:
    data = read_binary(path)
    resolved = resolve_sites(data)
    print(f"二进制: {path}")
    print(f"站点数: {len(resolved)}")
    patched = 0
    for cfg, off, patch in resolved:
        state = check_site(data, cfg, off, patch)
        patched += state == "patched"
        print(f"  [{state:>9}] {cfg['id']} @ {hex(off)}")
    print(f"已补丁: {patched}/{len(resolved)}")
    return 0


def cmd_probe(path: pathlib.Path) -> int:
    data = read_binary(path)
    resolved = resolve_sites(data)
    print(f"探针: 全部 {len(resolved)} 个站点定位并验证成功")
    for cfg, off, patch in resolved:
        print(f"  OK {cfg['id']} @ {hex(off)} patch={patch.hex()} head={bytes(data[off:off+8]).hex()}")
    return 0


def cmd_accept_shapes(path: pathlib.Path) -> int:
    """把当前(干净)二进制的 stock 形状指纹记录进 site_shapes_win.json。

    input=exe 路径; output=写入 win/site_shapes_win.json(已有指纹保留, 新的追加);
    预期=对应上游 --accept-shapes: 人工看过字节后才记录, 之后 --probe/--apply 用它对漂移。
    """
    backup = path.with_name(path.name + BACKUP_SUFFIX)
    source = backup if backup.exists() else path
    data = source.read_bytes()
    resolved = resolve_sites(data, check_shapes=False)
    shapes = site_shapes(data, resolved)
    known = json.loads(SHAPES_PATH.read_text(encoding="utf-8")) if SHAPES_PATH.exists() else {}
    added = 0
    for sid, shape in shapes.items():
        known.setdefault(sid, [])
        if shape not in known[sid]:
            known[sid].append(shape)
            added += 1
    SHAPES_PATH.write_text(
        json.dumps(known, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"已记录 {added} 个新形状(共 {len(shapes)} 个站点) -> {SHAPES_PATH}")
    return 0


def _pad_to_sections(data: bytearray) -> None:
    """把文件补齐到每个段的 raw_ptr+raw_size。

    input=已写入补丁的字节; output=原地补零; 
    预期=PE 加载器要求文件覆盖 SizeOfRawData: 追加段(#56 等)时最后一段声明的 rs 可能比实际写到的
    位置更长, 文件短了会直接报"不是有效的 Win32 应用程序"(踩过)。
    """
    e = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e + 6)[0]
    opt = e + 24
    tab = opt + struct.unpack_from("<H", data, e + 20)[0]
    need = 0
    for i in range(nsec):
        h = tab + 40 * i
        rs, rp = struct.unpack_from("<II", data, h + 16)
        need = max(need, rp + rs)
    if len(data) < need:
        data += b"\x00" * (need - len(data))


def cmd_apply(path: pathlib.Path) -> int:
    data = bytearray(read_binary(path))
    bak = path.with_name(path.name + BACKUP_SUFFIX)
    if not bak.exists():
        bak.write_bytes(bytes(data))
        print(f"已备份: {bak}")
    resolved = resolve_sites(bytes(data))
    for cfg, off, patch in resolved:
        if check_site(bytes(data), cfg, off, patch) == "patched":
            print(f"  跳过(已补丁): {cfg['id']}")
            continue
        if off > len(data):
            data += b"\x00" * (off - len(data))   # 追加段: 负载在文件末尾, 先把文件补齐
        data[off : off + len(patch)] = patch
        print(f"  已补丁: {cfg['id']} @ {hex(off)} <- {patch.hex()}")
    _pad_to_sections(data)
    path.write_bytes(bytes(data))
    print(f"写入完成: {path}")
    return 0


def cmd_revert(path: pathlib.Path) -> int:
    bak = path.with_name(path.name + BACKUP_SUFFIX)
    if not bak.exists():
        raise PatchError(f"找不到备份, 拒绝还原: {bak}")
    path.write_bytes(bak.read_bytes())
    print(f"已从备份还原: {bak} -> {path}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Windows(x86-64) agy 数据驱动补丁器")
    ap.add_argument("binary", nargs="?", default=str(DEFAULT_BINARY), help="agy.exe 路径")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--status", action="store_true", help="显示补丁状态")
    g.add_argument("--probe", action="store_true", help="只验证站点定位/锚点")
    g.add_argument("--apply", action="store_true", help="应用补丁(先备份)")
    g.add_argument("--revert", action="store_true", help="从 .win.orig 备份还原")
    g.add_argument("--accept-shapes", action="store_true",
                   help="记录干净二进制的 stock 形状指纹(win/site_shapes_win.json)")
    args = ap.parse_args()
    path = pathlib.Path(args.binary)
    try:
        if args.status:
            return cmd_status(path)
        if args.probe:
            return cmd_probe(path)
        if args.apply:
            rc = cmd_apply(path)
            # 同步 Windows 适配的 skills/hooks 到 ~/.gemini/config/（仅默认安装路径，避免污染沙箱副本）
            # input=apply 动作+二进制路径; output=skills/hooks 同步; 预期=幂等+不覆盖用户已有 hook
            if path.resolve() == pathlib.Path(DEFAULT_BINARY).resolve():
                from .sync_extra import sync_skills_hooks
                sync_skills_hooks()
            return rc
        if args.revert:
            return cmd_revert(path)
        if args.accept_shapes:
            return cmd_accept_shapes(path)
    except PatchError as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    return 1

