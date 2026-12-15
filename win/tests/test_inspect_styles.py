"""Windows 侧只读 CLI 检查: win/symdis.py 对坏文件报人话、对真二进制能出反汇编。

上游 tests/test_inspect_styles.py 测的是 inspect_agy.py --styles(ARM64 样式元数据);
Windows 对应物是 win/symdis.py(符号化 x86-64 反汇编)。坏文件必须 exit!=0 + "不可用",
不能吐 traceback。
"""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

WIN = Path(__file__).resolve().parents[1]
ROOT = WIN.parent
# 默认找本地解包的 stock 二进制; 沙箱验证可给 AGY_STOCK_BINARY 指到临时副本
STOCK = Path(os.environ.get("AGY_STOCK_BINARY", ROOT / "releases/1.5.31/unpacked/antigravity"))


class SymbolDisassemblerTests(unittest.TestCase):
    def symdis(self, binary, *args):
        return subprocess.run(
            [sys.executable, str(WIN / "symdis.py"), "--binary", str(binary), *args],
            capture_output=True, text=True,
        )

    def test_unavailable_metadata_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "agy.exe"
            binary.write_bytes(b"short")
            result = self.symdis(binary, "--addr", "0x0", "--len", "0x10")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("不可用", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @unittest.skipUnless(STOCK.is_file(), "需要本地 agy v1.5.31 stock 二进制")
    def test_symbol_lookup_and_disassembly(self):
        result = self.symdis(STOCK, "--func", "userInputLoop", "--len", "0x20")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("userInputLoop", result.stdout)
        self.assertRegex(result.stdout, r"\n  \+0x0 0x[0-9a-f]+: [0-9a-f]+ +[a-z]")

    @unittest.skipUnless(STOCK.is_file(), "需要本地 agy v1.5.31 stock 二进制")
    def test_address_disassembly_names_the_function(self):
        sys.path.insert(0, str(WIN))
        import pe_backend
        addr = pe_backend.locate_target_functions_pe(STOCK.read_bytes())["userInputLoop"][0]
        result = self.symdis(STOCK, "--addr", hex(addr), "--len", "0x20")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("userInputLoop", result.stdout)


if __name__ == "__main__":
    unittest.main()
