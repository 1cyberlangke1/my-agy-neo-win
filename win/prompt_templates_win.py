#!/usr/bin/env python3
"""Windows PE 版 agy 的 embed.FS 系统提示词模板覆盖器。

与 macOS 版 prompt_templates.py 同源，但把 VM_BASE(0x100000000) 地址换算换成
PE 的 ImageBase+RVA（经 pe_backend.rva_to_file_off）。模板内容跨平台完全一致
（5 个被改模板的 stock_sha256 已验证与 macOS 版一致），故直接复用
templates/v<ver>/system_prompts/ 的覆盖文本与 prompt_overrides.json。

Input: agy.exe 路径 + 版本目录。Output: --probe 报告 / --apply 就地覆盖模板槽 / --revert 还原。
Expected: 只改 5 个模板槽的字节(等长 Go 注释填充)，不动其他数据；幂等。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys

_HERE = pathlib.Path(__file__).resolve().parent
for _p in (_HERE, _HERE.parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import pe_backend

IMAGE_BASE = 0x140000000
ROOT = b"google3/third_party/jetski/prompt/template_provider/templates/"
# 上游 templates/ 在仓库根, 与 macOS 版共用同一份 vX 目录。
TEMPLATES = _HERE.parent / "templates"


def slots_from_pe(data: bytes) -> dict[str, tuple[int, bytes]]:
    """遍历 embed.FS 模板表，返回 {相对名: (file_offset, content)}。"""
    secs = pe_backend.parse_pe_sections(data)

    def va2fo(va: int) -> int | None:
        return pe_backend.rva_to_file_off(secs, va - IMAGE_BASE)

    name = ROOT + b"system_prompts/identity.tmpl"
    nfo = data.find(name)
    if nfo < 0:
        raise RuntimeError("identity.tmpl embed entry not found")
    nva = pe_backend.file_off_to_rva(secs, nfo) + IMAGE_BASE
    first = None
    pos = 0
    while True:
        i = data.find(struct.pack("<QQ", nva, len(name)), pos)
        if i < 0:
            break
        dv, _dl = struct.unpack_from("<QQ", data, i + 16)
        if va2fo(dv) is not None:
            first = i
            break
        pos = i + 1
    if first is None:
        raise RuntimeError("identity.tmpl embed.FS 4-tuple entry not found")

    out: dict[str, tuple[int, bytes]] = {}
    for step in (-48, 48):
        e = first if step > 0 else first - 48
        while 0 <= e < len(data) - 32:
            nv, nl, dv, dl = struct.unpack_from("<QQQQ", data, e)
            if not (0 < nl < 512) or not (IMAGE_BASE <= nv < IMAGE_BASE + len(data)):
                break
            fo = va2fo(nv)
            if fo is None:
                break
            nm = data[fo : fo + nl]
            if not nm.startswith(ROOT):
                break
            if dl:
                dfo = va2fo(dv)
                if dfo is None:
                    break
                out[nm[len(ROOT):].decode()] = (dfo, bytes(data[dfo : dfo + dl]))
            e += step
    return out


def comment_padding(length: int) -> bytes:
    """length bytes that render to nothing; spaces when too short for a Go comment."""
    if length < 12:
        return b" " * length
    return b"{{- /*" + b" " * (length - 12) + b"*/ -}}"


def fill_slot(text: bytes, slot_length: int, name: str) -> bytes:
    """text padded to exactly slot_length bytes; empty text blanks the slot."""
    if len(text) > slot_length:
        raise RuntimeError(f"{name}: replacement {len(text)}B exceeds slot {slot_length}B")
    return text + comment_padding(slot_length - len(text))


def resolve(data: bytes, version: str) -> list[dict]:
    """Compute every override: (name, slot_offset, original, patched, state)."""
    vdir = TEMPLATES / f"v{version}"
    desired_dir = vdir / "system_prompts"
    manifest = json.loads((vdir / "prompt_overrides.json").read_text(encoding="utf-8"))
    entries = manifest.get("templates", {})
    files = sorted(str(p.relative_to(desired_dir)) for p in desired_dir.rglob("*.tmpl"))
    slots = slots_from_pe(data)
    result = []
    for name in files:
        key = "system_prompts/" + name
        if key not in slots:
            raise RuntimeError(f"{name}: no embed.FS slot in this binary")
        off, cur = slots[key]
        want = entries.get(name, {}).get("stock_sha256")
        patched = fill_slot((desired_dir / name).read_bytes().rstrip(b"\n"), len(cur), name)
        is_stock = hashlib.sha256(cur).hexdigest() == want
        is_ours = cur == patched
        state = "stock" if is_stock else ("patched" if is_ours else "unknown")
        result.append({"name": name, "off": off, "orig": cur, "patched": patched, "state": state})
    return result


def main() -> int:
    ap = argparse.ArgumentParser(description="Apply system-prompt template overrides to Windows agy.exe")
    ap.add_argument("action", choices=["probe", "apply", "revert"])
    ap.add_argument("--binary", type=pathlib.Path,
                    default=pathlib.Path.home() / "AppData/Local/agy/bin/agy.exe")
    ap.add_argument("--version", default="1.5.18")
    args = ap.parse_args()
    data = bytearray(args.binary.read_bytes())
    changes = resolve(data, args.version)
    action = "--" + args.action
    if action == "--probe":
        for c in changes:
            print(f"  {c['state']:7} {c['name']} @ {c['off']:#x}")
        print(f"probe: {len(changes)} templates, states="
              + str({s: sum(c['state'] == s for c in changes) for s in ('stock', 'patched', 'unknown')}))
        return 0
    out = bytearray(data)
    bak = args.binary.with_suffix(".exe.tplbak")
    if action == "--apply":
        for c in changes:
            off = c["off"]
            out[off : off + len(c["patched"])] = c["patched"]
        if out != data:
            if not bak.exists():
                bak.write_bytes(data)
                print(f"backup -> {bak}")
            args.binary.write_bytes(out)
            print(f"{action}: wrote {args.binary}")
        else:
            print(f"{action}: no change")
    elif action == "--revert":
        # Restore the whole original binary from the backup taken at apply time;
        # reading `orig` off the current (already patched) slots cannot recover stock bytes.
        if not bak.exists():
            print(f"--revert: no backup at {bak}; nothing to restore")
            return 0
        original = bak.read_bytes()
        if len(original) != len(data):
            raise RuntimeError("backup size mismatch; refuse to revert")
        args.binary.write_bytes(original)
        bak.unlink()
        print(f"--revert: restored from {bak}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
