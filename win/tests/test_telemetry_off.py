"""遥测关断站点: 配置完整 + 符号能定位 + 当前字节在 stock/patched 两态之一。

Input: 环境变量 AGY_STOCK_BINARY(或 releases/1.5.31/unpacked/antigravity) 指向 stock 二进制。
Output: unittest 结果。
Expected: 只读; 无二进制时 skip。
"""
import json
import os
import sys
import unittest
from pathlib import Path

WIN = Path(__file__).resolve().parents[1]
ROOT = WIN.parent
sys.path.insert(0, str(WIN))

STOCK = Path(os.environ.get("AGY_STOCK_BINARY", ROOT / "releases/1.5.31/unpacked/antigravity"))
STOCK_ENTRY = bytes.fromhex("4c8d6424d8")   # lea r12,[rsp-0x28]
PATCH_ENTRY = bytes.fromhex("31c090c3")      # xor eax,eax; nop; ret
SITE_ID = "telemetry_clearcut_off"


class TelemetrySiteConfigTests(unittest.TestCase):
    """配置层: 不依赖二进制。"""

    def test_site_is_declared(self):
        data = json.loads((WIN / "sites_win.json").read_text(encoding="utf-8"))
        site = next((s for s in data["sites"] if s["id"] == SITE_ID), None)
        self.assertIsNotNone(site, f"{SITE_ID} 未在 sites_win.json 里")
        self.assertEqual(site["strategy"], "return_const")
        self.assertEqual(site["symbol"], "clearcut.(*Client).Log")
        self.assertEqual(int(site.get("value", 0)), 0)
        # 锚点必须落在补丁字节之后(apply 前后都不变), 否则幂等会炸
        self.assertEqual(site["verify_after"], "d84d3b6610")
        self.assertEqual(site["verify_after_off"], 4)

    def test_patch_bytes_are_early_return(self):
        sys.path.insert(0, str(WIN))
        from agy_patch_win.base import encode_return_const
        self.assertEqual(encode_return_const(0), PATCH_ENTRY)


@unittest.skipUnless(STOCK.is_file(), "需要本地 agy stock 二进制 (AGY_STOCK_BINARY)")
class TelemetrySiteBinaryTests(unittest.TestCase):
    """二进制层: 符号定位 + stock/patched 双形态。"""

    @classmethod
    def setUpClass(cls):
        import pe_backend
        cls.data = STOCK.read_bytes()
        cls.funcs = pe_backend.locate_symbols_pe(cls.data, {"clearcut.(*Client).Log"})

    def test_symbol_is_located(self):
        self.assertIn("clearcut.(*Client).Log", self.funcs)

    def test_entry_is_stock_or_patched(self):
        off = self.funcs["clearcut.(*Client).Log"][0]
        head = self.data[off:off + len(STOCK_ENTRY)]
        self.assertIn(head, (STOCK_ENTRY, PATCH_ENTRY))

    def test_anchor_after_patch_is_stable(self):
        off = self.funcs["clearcut.(*Client).Log"][0]
        self.assertEqual(self.data[off + 4:off + 9].hex(), "d84d3b6610")


if __name__ == "__main__":
    unittest.main()
