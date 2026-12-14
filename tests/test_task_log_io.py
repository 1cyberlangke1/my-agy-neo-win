"""Offline unit tests for the standalone `task-log-io` patch group."""

from __future__ import annotations

from pathlib import Path
import struct
import unittest

from agy_patch import ops, registry
from agy_patch.asm import (
    GOPCLN_MAGIC_120,
    LC_SEGMENT_64,
    MH_MAGIC_64,
    VM_BASE,
    _go_text_end_cave,
    branch_target,
    encode_adrp_add,
    encode_b,
    encode_bl,
)
from agy_patch.cortex import (
    TASK_LOG_POLL_PATCHED_NS,
    TASK_LOG_POLL_STOCK_NS,
    _resolve_task_log_io_sites,
)

ROOT = Path(__file__).resolve().parents[1]
STOCK_CANDIDATES = (
    ROOT / "releases/1.5.30/unpacked/antigravity",
    Path.home() / ".local/bin/agy-bin.v1.5.30.orig",
)
STOCK_BINARY = next((p for p in STOCK_CANDIDATES if p.is_file()), None)


def _movz_movk(reg: int, val: int) -> bytes:
    return struct.pack("<II", 0xD2800000 | ((val & 0xFFFF) << 5) | reg, 0xF2A00000 | (((val >> 16) & 0xFFFF) << 5) | reg)


def _build_synthetic_macho(
    *,
    maxpc_off: int = 0x24F1,
    etext_off: int = 0x2500,
    cave_fill: bytes | None = None,
) -> tuple[bytearray, dict[str, tuple[int, int]]]:
    """Build a minimal valid 64-bit Mach-O with Go pclntab, moduledata, and the 5 `task-log-io` functions."""
    total_size = 0x4000
    buf = bytearray(total_size)

    text_off, text_size = 0x1000, 0x1600  # 0x1000..0x2600 (includes [maxpc, etext) and trailing cgo slot)
    rodata_off, rodata_size = 0x2600, 0x200
    gopcln_off, gopcln_size = 0x2800, 0x200
    gomod_off, gomod_size = 0x3000, 0x200

    # Mach-O 64-bit header: 2 LC_SEGMENT_64 commands (__TEXT with 3 sections, __DATA with 1 section).
    seg_text_size = 72 + 3 * 80
    seg_data_size = 72 + 1 * 80
    struct.pack_into("<IIIIIIII", buf, 0, MH_MAGIC_64, 0x0100000C, 0, 2, 2, seg_text_size + seg_data_size, 0, 0)

    def pack_section(pos: int, sect: bytes, seg: bytes, addr: int, size: int, off: int) -> None:
        buf[pos : pos + len(sect)] = sect
        buf[pos + 16 : pos + 16 + len(seg)] = seg
        struct.pack_into("<QQII", buf, pos + 32, addr, size, off, 2)

    p = 32
    struct.pack_into("<II", buf, p, LC_SEGMENT_64, seg_text_size)
    buf[p + 8 : p + 14] = b"__TEXT"
    struct.pack_into("<QQQQIIII", buf, p + 24, VM_BASE, 0x3000, 0, 0x3000, 5, 5, 3, 0)
    pack_section(p + 72, b"__text", b"__TEXT", VM_BASE + text_off, text_size, text_off)
    pack_section(p + 152, b"__rodata", b"__TEXT", VM_BASE + rodata_off, rodata_size, rodata_off)
    pack_section(p + 232, b"__lrodata_gopcln", b"__TEXT", VM_BASE + gopcln_off, gopcln_size, gopcln_off)

    p += seg_text_size
    struct.pack_into("<II", buf, p, LC_SEGMENT_64, seg_data_size)
    buf[p + 8 : p + 14] = b"__DATA"
    struct.pack_into("<QQQQIIII", buf, p + 24, VM_BASE + 0x3000, 0x1000, 0x3000, 0x1000, 3, 3, 1, 0)
    pack_section(p + 72, b"__go_module", b"__DATA", VM_BASE + gomod_off, gomod_size, gomod_off)

    # Minimal Go 1.20+ pclntab header with nfunctab=1 and sentinel entry at maxpc_off.
    nfunc = 1
    functab_rel = 0x80
    struct.pack_into("<IHBBQQQQQQQQ", buf, gopcln_off, GOPCLN_MAGIC_120, 0, 4, 8, nfunc, 0, 0, 0, 0, 0, 0, functab_rel)
    struct.pack_into("<II", buf, gopcln_off + functab_rel, 0, 0)
    struct.pack_into("<II", buf, gopcln_off + functab_rel + 8, maxpc_off - text_off, 0)

    # Minimal __DATA,__go_module containing (minpc, maxpc, text, etext).
    struct.pack_into("<QQQQ", buf, gomod_off + 0xA0, VM_BASE + text_off, VM_BASE + maxpc_off, VM_BASE + text_off, VM_BASE + etext_off)

    # Truncation format string in __rodata.
    marker_off = rodata_off + 0x20
    marker = b"<truncated %d bytes>\n"
    buf[marker_off : marker_off + len(marker)] = marker

    # Layout the 5 functions inside __text.
    funcs = {
        "timeNewTicker": (0x1100, 0x1140),
        "toValidUTF8": (0x1200, 0x1240),
        "waitInBackground": (0x1400, 0x1500),
        "waitInBackgroundFlush": (0x1600, 0x1700),
        "truncateTaskLogOutput": (0x1800, 0x1900),
    }

    # waitInBackground: load func1 -> stp closure [sp,#0x170] -> initial closure flush -> decoy ReceiveCh blr -> 1s ticker -> notify 1e9 * x3.
    wib = funcs["waitInBackground"][0]
    flush = funcs["waitInBackgroundFlush"][0]
    tick = funcs["timeNewTicker"][0]
    buf[wib + 0x00 : wib + 0x08] = encode_adrp_add(VM_BASE + wib + 0x00, VM_BASE + flush, 1)
    struct.pack_into("<I", buf, wib + 0x08, 0xA91703E1)  # stp x1, x0, [sp, #0x170]
    struct.pack_into("<III", buf, wib + 0x10, 0xF940BBE0, 0x9105C3FA, 0xD63F0000)  # ldr x0,[sp,#0x170]; add x26,sp,#0x170; blr x0
    struct.pack_into("<I", buf, wib + 0x20, 0xD63F0020)  # decoy unrelated blr x1 (mirrors taskHandle.ReceiveCh)
    buf[wib + 0x28 : wib + 0x30] = _movz_movk(0, TASK_LOG_POLL_STOCK_NS)
    buf[wib + 0x30 : wib + 0x34] = encode_bl(VM_BASE + wib + 0x30, VM_BASE + tick)
    buf[wib + 0x40 : wib + 0x48] = _movz_movk(4, TASK_LOG_POLL_STOCK_NS)
    struct.pack_into("<I", buf, wib + 0x48, 0x9B047C63)  # mul x3, x3, x4 (notification timeout)

    # waitInBackground.func1: ldr x0,[sp,#0x50]; ldr x1,[sp,#0x38]; bl toValidUTF8; mov x3,x0; mov x4,x1; orr x5,xzr,#1; blr x6.
    utf8 = funcs["toValidUTF8"][0]
    struct.pack_into("<II", buf, flush + 0x20, 0xF9402BE0, 0xF9401FE1)
    buf[flush + 0x28 : flush + 0x2C] = encode_bl(VM_BASE + flush + 0x28, VM_BASE + utf8)
    struct.pack_into("<II", buf, flush + 0x2C, 0xF94027E2, 0xF9400C42)
    struct.pack_into("<III", buf, flush + 0x34, 0xAA0003E3, 0xAA0103E4, 0xB24003E5)
    struct.pack_into("<I", buf, flush + 0x44, 0xD63F00C0)  # blr x6 (LogProgress)

    # truncateTaskLogOutput: stack check, cmp x2,#0; b.le, cmp x1,x2; b.gt, bl toValidUTF8, adrp+add marker.
    trunc = funcs["truncateTaskLogOutput"][0]
    struct.pack_into("<I", buf, trunc + 0x00, 0xF9400B90)  # ldr x16, [x28, #0x10]
    struct.pack_into("<II", buf, trunc + 0x10, 0xF100005F, 0x5400010D)  # cmp x2, #0; b.le
    struct.pack_into("<II", buf, trunc + 0x1C, 0xEB02003F, 0x540000CC)  # cmp x1, x2; b.gt
    buf[trunc + 0x28 : trunc + 0x2C] = encode_bl(VM_BASE + trunc + 0x28, VM_BASE + utf8)
    buf[trunc + 0x38 : trunc + 0x40] = encode_adrp_add(VM_BASE + trunc + 0x38, VM_BASE + marker_off, 0)

    if cave_fill is not None:
        cave = (maxpc_off + 3) & ~3
        buf[cave : cave + len(cave_fill)] = cave_fill

    return buf, funcs


class TaskLogIOTests(unittest.TestCase):
    def test_synthetic_resolve_apply_reresolve_and_revert(self):
        data, funcs = _build_synthetic_macho()
        sites = _resolve_task_log_io_sites(data, funcs)
        self.assertEqual(len(sites), 3)
        self.assertTrue(all(s.domain == "task-log-io" for s in sites))

        tick_site, call_site, cave_site = sites
        self.assertEqual(tick_site.offset, 0x1428)
        self.assertEqual(tick_site.original, _movz_movk(0, TASK_LOG_POLL_STOCK_NS))
        self.assertEqual(tick_site.patched, _movz_movk(0, TASK_LOG_POLL_PATCHED_NS))

        self.assertEqual(cave_site.offset, 0x24F4)
        self.assertEqual(cave_site.original, bytes(8))
        orr_word, b_word = struct.unpack("<II", cave_site.patched)
        self.assertEqual(orr_word, 0xB26E03E2)  # orr x2, xzr, #0x40000
        self.assertEqual(branch_target(b_word, cave_site.offset + 4), funcs["truncateTaskLogOutput"][0])

        self.assertEqual(call_site.offset, 0x1628)
        bl_word = struct.unpack("<I", call_site.patched)[0]
        self.assertEqual(branch_target(bl_word, call_site.offset), cave_site.offset)

        for s in sites:
            self.assertEqual(ops.site_state(data, s), "unpatched")

        # Apply and verify notification timeout multiplier at 0x1440..0x144c is untouched.
        notify_before = bytes(data[0x1440:0x144C])
        patched = bytearray(data)
        for s in sites:
            patched[s.offset : s.offset + len(s.patched)] = s.patched
        self.assertEqual(bytes(patched[0x1440:0x144C]), notify_before)

        # Re-resolving on patched bytes succeeds identically and reports "patched".
        sites2 = _resolve_task_log_io_sites(patched, funcs)
        self.assertEqual(sites, sites2)
        for s in sites2:
            self.assertEqual(ops.site_state(patched, s), "patched")

        # Reverting restores the exact stock bytes.
        for s in sites2:
            patched[s.offset : s.offset + len(s.original)] = s.original
        self.assertEqual(patched, data)

    def test_refuses_unexpected_ticker_or_missing_notify_multiplier(self):
        data, funcs = _build_synthetic_macho()
        # Wrong immediate (2s instead of 1s)
        bad_imm = bytearray(data)
        bad_imm[0x1428:0x1430] = _movz_movk(0, 2_000_000_000)
        with self.assertRaisesRegex(RuntimeError, "expected 1s"):
            _resolve_task_log_io_sites(bad_imm, funcs)

        # Duplicate time.NewTicker call
        dup_tick = bytearray(data)
        dup_tick[0x1460:0x1464] = encode_bl(VM_BASE + 0x1460, VM_BASE + funcs["timeNewTicker"][0])
        with self.assertRaisesRegex(RuntimeError, "expected 1 time.NewTicker call"):
            _resolve_task_log_io_sites(dup_tick, funcs)

        # Missing separate notification timeout multiplier, or multiplier reusing x0
        no_notify = bytearray(data)
        no_notify[0x1440:0x144C] = bytes(12)
        with self.assertRaisesRegex(RuntimeError, "notification-timeout 1e9 multiplier"):
            _resolve_task_log_io_sites(no_notify, funcs)
        notify_x0 = bytearray(data)
        notify_x0[0x1440:0x1448] = _movz_movk(0, TASK_LOG_POLL_STOCK_NS)
        struct.pack_into("<I", notify_x0, 0x1448, 0x9B007C63)  # mul x3, x3, x0
        with self.assertRaisesRegex(RuntimeError, "notification-timeout 1e9 multiplier"):
            _resolve_task_log_io_sites(notify_x0, funcs)

        # Branch jumping into waitInBackground ticker immediate / call
        bad_tick_branch = bytearray(data)
        bad_tick_branch[0x1464:0x1468] = encode_b(VM_BASE + 0x1464, VM_BASE + 0x142C)
        with self.assertRaisesRegex(RuntimeError, "branches into it"):
            _resolve_task_log_io_sites(bad_tick_branch, funcs)

        # Missing initial closure flush must fail even when unrelated ReceiveCh blr x1 remains at 0x1420.
        no_init = bytearray(data)
        no_init[0x1418:0x141C] = struct.pack("<I", 0xD503201F)
        with self.assertRaisesRegex(RuntimeError, "missing initial closure flush"):
            _resolve_task_log_io_sites(no_init, funcs)

    def test_refuses_unsafe_cave_or_abi_drift(self):
        # Non-zero Go-end cave
        dirty_cave, funcs = _build_synthetic_macho(cave_fill=b"\x01\x00\x00\x00\x00\x00\x00\x00")
        with self.assertRaisesRegex(RuntimeError, "not zero-filled"):
            _resolve_task_log_io_sites(dirty_cave, funcs)

        # Insufficient space between maxpc and etext (< 8B)
        tight_cave, funcs = _build_synthetic_macho(maxpc_off=0x24F9, etext_off=0x2500)
        with self.assertRaisesRegex(RuntimeError, "Go-end cave"):
            _resolve_task_log_io_sites(tight_cave, funcs)

        # Clobbering x0/x1 or inserting a non-load at call_off+4..+8
        bad_mid, funcs = _build_synthetic_macho()
        struct.pack_into("<I", bad_mid, 0x162C, 0xF94027E0)  # ldr x0, [sp, #0x48] (clobbers return x0)
        with self.assertRaisesRegex(RuntimeError, "unexpected instruction"):
            _resolve_task_log_io_sites(bad_mid, funcs)

        # Missing LogProgress overwrite=true after UTF-8 call
        bad_post, funcs = _build_synthetic_macho()
        struct.pack_into("<I", bad_post, 0x163C, 0xAA1F03E5)  # mov x5, xzr
        with self.assertRaisesRegex(RuntimeError, "LogProgress argument marshaling"):
            _resolve_task_log_io_sites(bad_post, funcs)

        # Branch jumping directly into the UTF-8 call site (0x1628) or mid-pair to ldr x1 (0x1624, skipping ldr x0)
        for target_off in (0x1628, 0x1624):
            bad_branch, funcs = _build_synthetic_macho()
            bad_branch[0x1610:0x1614] = encode_b(VM_BASE + 0x1610, VM_BASE + target_off)
            with self.assertRaisesRegex(RuntimeError, "branches into it"):
                _resolve_task_log_io_sites(bad_branch, funcs)

        # Stray branches into trampoline from func1 (0x24f8), waitInBackground (0x24f4), or truncateTaskLogOutput (0x24f4)
        for src_off, target_off in ((0x1610, 0x24F8), (0x1464, 0x24F4), (0x1850, 0x24F4)):
            bad_cave_branch, funcs = _build_synthetic_macho()
            bad_cave_branch[src_off : src_off + 4] = encode_b(VM_BASE + src_off, VM_BASE + target_off)
            with self.assertRaisesRegex(RuntimeError, "branches into it"):
                _resolve_task_log_io_sites(bad_cave_branch, funcs)

        # truncateTaskLogOutput missing marker or signature check
        bad_trunc, funcs = _build_synthetic_macho()
        struct.pack_into("<I", bad_trunc, 0x1810, 0xD503201F)
        with self.assertRaisesRegex(RuntimeError, "signature checks"):
            _resolve_task_log_io_sites(bad_trunc, funcs)

    def test_go_text_end_cave_rejects_bad_size_or_moduledata(self):
        data, _ = _build_synthetic_macho()
        self.assertEqual(_go_text_end_cave(data, 8), 0x24F4)
        with self.assertRaises(ValueError):
            _go_text_end_cave(data, 6)
        non_exec = bytearray(data)
        struct.pack_into("<I", non_exec, 32 + 60, 1)  # __TEXT initprot = read-only (no execute)
        with self.assertRaisesRegex(RuntimeError, "not readable and executable"):
            _go_text_end_cave(non_exec, 8)
        corrupt_mod = bytearray(data)
        corrupt_mod[0x30A0:0x30C0] = bytes(32)
        with self.assertRaisesRegex(RuntimeError, "firstmoduledata|__DATA,__go_module"):
            _go_text_end_cave(corrupt_mod, 8)
        for bad_etext in (0x24E0, 0x2700):  # etext < maxpc, and etext > text_end (0x2600)
            bad_bounds, _ = _build_synthetic_macho(etext_off=bad_etext)
            with self.assertRaisesRegex(RuntimeError, "Unexpected moduledata text bounds"):
                _go_text_end_cave(bad_bounds, 8)

    @unittest.skipUnless(STOCK_BINARY is not None, "requires local agy v1.5.30 stock binary")
    def test_v1530_stock_resolves_and_shapes_are_reviewed(self):
        data = bytearray(STOCK_BINARY.read_bytes())
        groups = registry.resolve_site_groups(data, "1.5.30", strict=True)
        sites = groups["task-log-io"]
        self.assertIsInstance(sites, tuple)
        self.assertEqual(len(sites), 3)
        for s in sites:
            self.assertEqual(ops.site_state(data, s), "unpatched")
        self.assertEqual(ops.unreviewed_shapes(data, sites), [])

        for s in sites:
            data[s.offset : s.offset + len(s.patched)] = s.patched
        groups_patched = registry.resolve_site_groups(data, "1.5.30", strict=False)
        self.assertEqual(groups_patched["task-log-io"], sites)
        for s in sites:
            self.assertEqual(ops.site_state(data, s), "patched")


if __name__ == "__main__":
    unittest.main()
