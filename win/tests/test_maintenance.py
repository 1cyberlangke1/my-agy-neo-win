"""Windows 侧离线回归: 升级演练 / 补丁器 CLI / 形状复核 / 模板槽位。

与上游 tests/test_maintenance.py 的差异(按 win 实际改写, 其余 skip 带理由):
- 上游测 agy_patch.ops(ARM 版 apply_patch/_sync_file_atomic/doctor), Windows 补丁器是
  agy_patch_win.ops, 没有 doctor(由 patch_agy_win --status 覆盖), 故按 win 语义重写。
- 上游的 _rehearsal_result 判定表在 win 侧内联在 rehearse.finish 里 => skip, 由 live 演练覆盖。
"""

from contextlib import redirect_stderr, redirect_stdout
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

WIN = pathlib.Path(__file__).resolve().parents[1]
ROOT = WIN.parent
for _p in (str(WIN), str(ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import probe_agy_win  # noqa: E402
import prompt_templates_win  # noqa: E402
from agy_patch_win import base, ops  # noqa: E402
from agy_patch_win import sync_extra  # noqa: E402


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)

    def test_no_update_never_deletes_caller_files(self):
        # 调用方给的 --dir 归调用方所有: 无更新时只删自己开的私有子目录
        marker = self.root / "old/agy"
        marker.parent.mkdir()
        marker.write_text("mine")
        result = subprocess.CompletedProcess([], 0, "Up to date.", "")
        with patch.object(probe_agy_win.subprocess, "run", return_value=result), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(probe_agy_win.rehearse(None, marker, self.root, False), 0)
        self.assertEqual(marker.read_text(), "mine")
        self.assertEqual(list(self.root.iterdir()), [marker.parent])

    def test_status_fails_on_missing_binary_with_human_error(self):
        with patch.object(sys, "argv", ["patch_agy_win.py", "--status", str(self.root / "absent")]), \
                redirect_stderr(io.StringIO()) as err:
            self.assertEqual(ops.main(), 2)
        self.assertIn("找不到 agy 二进制", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_custom_apply_leaves_home_alone(self):
        target = self.root / "agy.exe"
        with (patch.object(sys, "argv", ["patch_agy_win.py", "--apply", str(target)]),
              patch.object(ops, "cmd_apply", return_value=0),
              patch.object(sync_extra, "sync_skills_hooks") as skills):
            self.assertEqual(ops.main(), 0)
        skills.assert_not_called()

    def test_shapes_mask_stack_slots_but_follow_instructions(self):
        a = base.stock_shape_x64(bytes.fromhex("488b8c24e80b0000"))   # mov rcx,[rsp+0xbe8]
        b = base.stock_shape_x64(bytes.fromhex("488b8c24f00b0000"))   # mov rcx,[rsp+0xbf0]
        c = base.stock_shape_x64(bytes.fromhex("4889c8c9c3"))         # mov rax,rcx;leave;ret
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_unreviewed_shapes_reports_only_unknown_fingerprints(self):
        stock = bytes.fromhex("488b8c24e80b0000")
        patch_bytes = b"\x00" * len(stock)
        site = ({"id": "x"}, 0, patch_bytes)
        shapes = self.root / "shapes.json"
        shapes.write_text("{}")
        with patch.object(base, "SHAPES_PATH", shapes):
            self.assertEqual(base.unreviewed_shapes(stock, [site]), ["x"])
            known = base.stock_shape_x64(stock)
            shapes.write_text('{"x": ["%s"]}' % known)
            self.assertEqual(base.unreviewed_shapes(stock, [site]), [])

    def test_verify_anchor_accepts_any_reviewed_shape(self):
        data = bytes.fromhex("9090909090909090")
        base.verify_anchor(data, 0, ["90", "91"], "x", skip=0)
        with self.assertRaises(base.PatchError):
            base.verify_anchor(data, 0, "92", "x", skip=0)

    def test_fill_slot_keeps_exact_length(self):
        out = prompt_templates_win.fill_slot(b"abc", 16, "t.tmpl")
        self.assertEqual(len(out), 16)
        self.assertTrue(out.startswith(b"abc"))
        self.assertEqual(prompt_templates_win.fill_slot(b"", 8, "t.tmpl"), b" " * 8)
        with self.assertRaises(RuntimeError):
            prompt_templates_win.fill_slot(b"x" * 9, 8, "t.tmpl")

    def test_prompt_package_missing_fails_loudly(self):
        with patch.object(prompt_templates_win, "TEMPLATES", self.root):
            with self.assertRaises(FileNotFoundError):
                prompt_templates_win.resolve(b"", "9.9.9")

    @unittest.skip("win 侧没有 _rehearsal_result 判定表(内联在 rehearse.finish), 由 live 演练覆盖")
    def test_rehearsal_never_declares_skips_or_differences_passed(self):
        pass

    @unittest.skip("win 侧无 doctor(上游 agy_patch.doctor 是 macOS 路径), 由 patch_agy_win --status 覆盖")
    def test_doctor_reports_missing_install(self):
        pass


if __name__ == "__main__":
    unittest.main()
