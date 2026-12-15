"""Shared dead-Halloween executable leaf slots, pclntab async-preempt guard, and logo data-slot helpers.

Starting in v1.5.31, `__TEXT` grew past 190 MiB so the `__TEXT` tail fill exceeded ARM64's +-128 MiB
direct `b`/`bl` branch range from `__text` callers (`quick.Highlight` reached 128.07 MiB). All five
pure-leaf detours (960B total) now share dead `halloween.renderLogoWith` (2,128B inside `__text`,
2-6 MiB from every caller), with `abi.FuncFlagAsm` (0x04) set on its pclntab `_func.flag` so
`runtime.isAsyncSafePoint` never preempts inside the cave.
"""

from __future__ import annotations

import struct

from .asm import GOPCLN_MAGIC_120, VM_BASE, _section_file_bounds, _slice_loads

ELAPSED_CODE = 0x1E0         # executable leaf detours + effort matcher in halloween.renderLogoWith
LIGHT_LEAF_ROOM = 0x80       # bytes Site #49h's leaf may take before Site #50i's detours
GAP_LEAF_ROOM = 0x40         # bytes Site #49k's leaf may take before Site #49h's
CODE_THEME_LEAF_ROOM = 0xE0  # bytes Site #58b's adaptive light/dark code-theme leaves take before Site #49k's
AUTO_COMPACT_LEAF_ROOM = 0x40  # bytes Site #7e's default 512K auto-compact leaf takes before Site #58b's

FUNC_FLAG_OFFSET = 0x29      # offset of `flag` uint8 inside Go 1.20+ runtime._func
FUNC_FLAG_ASM = 0x04         # internal/abi.FuncFlagAsm (bit 2): disables async preemption


def _leaf_cave_bounds(funcs: dict[str, tuple[int, int]]) -> tuple[int, int]:
    """File offsets [start, end) of dead `halloween.renderLogoWith` in `__TEXT,__text`."""
    return funcs["halloweenRenderLogoWith"]


def _elapsed_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #50i's executable leaf detours at the end of `halloween.renderLogoWith`."""
    start, end = _leaf_cave_bounds(funcs)
    base = (end - ELAPSED_CODE) & ~0xF
    if base < start:
        raise RuntimeError(
            f"halloween.renderLogoWith ({end - start}B) has no room for elapsedSuffix's {ELAPSED_CODE}B detours"
        )
    return base


def _light_detour_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #49h's stage-color leaf, before Site #50i's detours."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_elapsed_base(funcs) - LIGHT_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the stage-color leaf")
    return base


def _gap_leaf_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #49k's leaf, before Site #49h's stage-color leaf."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_light_detour_base(funcs) - GAP_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the pending gap's leaf")
    return base


def _code_theme_leaf_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #58b's adaptive light/dark code-theme leaves, before Site #49k's."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_gap_leaf_base(funcs) - CODE_THEME_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the adaptive code-theme leaves")
    return base


def _auto_compact_leaf_base(funcs: dict[str, tuple[int, int]]) -> int:
    """File offset of Site #7e's default 512K auto-compact leaf, before Site #58b's."""
    start, _ = _leaf_cave_bounds(funcs)
    base = (_code_theme_leaf_base(funcs) - AUTO_COMPACT_LEAF_ROOM) & ~0xF
    if base < start:
        raise RuntimeError("halloween.renderLogoWith has no room for the default auto-compact leaf")
    return base


def _pclntab_func_flag_offset(
    data: bytes | bytearray,
    func_start: int,
    asp_bounds: tuple[int, int],
) -> int:
    """Return the file offset of `_func.flag` in `__lrodata_gopcln` for `func_start`.

    Verifies `runtime.isAsyncSafePoint` checks `ldrb wR, [xM, #0x29]; tbnz wR, #2, ...` so a
    future Go ABI change to `_func.flag` or `abi.FuncFlagAsm` fails loudly at resolution time.
    """
    word = lambda o: struct.unpack_from("<I", data, o)[0]
    asp_hits = [
        o
        for o in range(asp_bounds[0], asp_bounds[1] - 4, 4)
        if (word(o) & 0xFFFFFC00) == (0x39400000 | (FUNC_FLAG_OFFSET << 10))
        and (word(o + 4) & 0xFFF8001F) == (0x37100000 | (word(o) & 0x1F))
    ]
    if len(asp_hits) != 1:
        raise RuntimeError(
            f"runtime.isAsyncSafePoint: expected 1 FuncFlagAsm check at +0x{FUNC_FLAG_OFFSET:x} bit 2, found {len(asp_hits)}"
        )

    text_off, _ = _section_file_bounds(data, "__TEXT", "__text")
    try:
        pcln_off, pcln_end = _section_file_bounds(data, "__TEXT", "__lrodata_gopcln")
    except RuntimeError:
        pcln_off, pcln_end = _section_file_bounds(data, "__TEXT", "__gopclntab")
    if struct.unpack_from("<I", data, pcln_off)[0] != GOPCLN_MAGIC_120:
        raise RuntimeError("Unsupported Go pclntab magic while locating _func.flag")

    nfunctab = struct.unpack_from("<Q", data, pcln_off + 8)[0]
    functab_off = pcln_off + struct.unpack_from("<Q", data, pcln_off + 64)[0]
    target_rel = func_start - text_off
    lo, hi = 0, nfunctab - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        entry_rel, info_rel = struct.unpack_from("<II", data, functab_off + mid * 8)
        if entry_rel == target_rel:
            fi = functab_off + info_rel
            if fi + FUNC_FLAG_OFFSET >= pcln_end or struct.unpack_from("<I", data, fi)[0] != entry_rel:
                raise RuntimeError(f"Malformed pclntab _func record for {hex(VM_BASE + func_start)}")
            flag_off = fi + FUNC_FLAG_OFFSET
            if data[flag_off] not in (0x00, FUNC_FLAG_ASM):
                raise RuntimeError(
                    f"Unexpected _func.flag {data[flag_off]:#x} for {hex(VM_BASE + func_start)}"
                )
            return flag_off
        if entry_rel < target_rel:
            lo = mid + 1
        else:
            hi = mid - 1
    raise RuntimeError(f"Function {hex(VM_BASE + func_start)} not found in pclntab functab")


def _halloween_logo_slices(data: bytes | bytearray, funcs: dict[str, tuple[int, int]]) -> list[tuple[int, int, int]]:
    """Return Halloween's two adjacent 14-row logo `[]string` slices as `[(ptr_va, len, hdr_va), ...]`."""
    rows: list[tuple[int, int, int]] = []
    seen_ptrs: set[int] = set()
    for _, va in _slice_loads(data, funcs["halloweenInit"]):
        ptr, n, cap = struct.unpack_from("<QQQ", data, va - VM_BASE)
        if n == cap == 14 and VM_BASE < ptr < VM_BASE + len(data) and ptr not in seen_ptrs:
            seen_ptrs.add(ptr)
            rows.append((ptr, n, va))
    rows.sort()
    if len(rows) != 2 or rows[0][0] + 16 * rows[0][1] != rows[1][0]:
        raise RuntimeError(f"halloween.init: expected two adjacent 14-row logo tables, found {rows}")
    return rows
