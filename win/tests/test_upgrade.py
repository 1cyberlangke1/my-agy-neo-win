"""Windows 侧离线回归: x86-64 编码器 / 包装器 / 状态栏 / ACP 模型名。

与上游 tests/test_upgrade.py 的分工:
- 上游测 ARM64 编码器与 macOS 脚本; 这里测 x64 等价物(win/x64codec.py)与 *_win.sh 副本。
- 不 import 上游 probe_agy(其 f-string 内含反斜杠, Python 3.11 直接 SyntaxError)。
"""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]     # 仓库根
WIN = ROOT / "win"
for _p in (str(WIN), str(ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import x64codec  # noqa: E402
from consult_gemini.service import normalize_model  # noqa: E402

ZSH = Path(r"C:\msys64\usr\bin\zsh.exe")
MSYS_BIN = ZSH.parent


class EncoderTests(unittest.TestCase):
    """x64codec: rel32 位移的边界与目标, 以及多字节 NOP 长度。"""

    def test_rel32_roundtrip(self):
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        for src, dst in ((0x1000, 0x2000), (0x140000000, 0x140001000), (0x100000000, 0x0FFFFF000)):
            for encode, mnemonic in ((x64codec.jmp_rel32, "jmp"), (x64codec.call_rel32, "call")):
                ins = next(md.disasm(encode(src, dst), src))
                self.assertEqual(ins.mnemonic, mnemonic)
                self.assertEqual(ins.operands[0].imm, dst)

    def test_rel32_out_of_range(self):
        # rel32 可表示 disp ∈ [-2^31, 2^31): 位移 = dst-(src+opcode+4), 越界即抛
        with self.assertRaises(ValueError):
            x64codec.jmp_rel32(0x1000, 0x1000 + (1 << 31) + 8)
        with self.assertRaises(ValueError):
            x64codec.call_rel32(0x1000, 0x1000 - (1 << 31) - 16)

    def test_jcc_targets(self):
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        for cond, mnemonic in (("e", "je"), ("ne", "jne"), ("l", "jl"), ("ge", "jge")):
            ins = next(md.disasm(x64codec.jcc_rel32(cond, 0x1000, 0x800), 0x1000))
            self.assertEqual(ins.mnemonic, mnemonic)
            self.assertEqual(ins.operands[0].imm, 0x800)
        with self.assertRaises(ValueError):
            x64codec.jcc_rel32("zz", 0, 0)

    def test_nop_lengths(self):
        for n in range(1, 40):
            self.assertEqual(len(x64codec.nop(n)), n)
        self.assertEqual(x64codec.nop(0), b"")


@unittest.skipUnless(ZSH.is_file(), "需要 MSYS2 zsh: C:\\msys64\\usr\\bin\\zsh.exe")
class ShellTests(unittest.TestCase):
    """hub-wrapper_win.sh: 参数透传 / 网关模型改写 / 自动压缩策略。"""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.env = {
            "HOME": str(self.home),
            "PATH": str(MSYS_BIN) + os.pathsep + os.environ["PATH"],
            "TERM": "xterm-256color",
            # 指向空目录: 别让 fallback 找到真实安装版 agy.exe
            "LOCALAPPDATA": str(self.home / "no-localappdata"),
        }
        self.config = self.home / ".gemini"
        self.config.mkdir()
        # 包装器优先 exec $HOME/.local/bin/agy; 用 stub 把 env+args 以 NUL 分隔吐出来
        stub = self.home / ".local/bin/agy-bin"
        stub.parent.mkdir(parents=True)
        stub.write_text(
            '#!/bin/sh\nprintf "%s\\0" "$AGY_CLI_AUTO_COMPACT_OVERRIDE" '
            '"$AGY_LLM_GATEWAY_MODELS" "$AGY_LLM_GATEWAY_URL" "$@"\n'
        )
        # Windows 上 os.chmod 只改只读位; MSYS2 的 +x 要经 zsh 的 chmod 才生效
        subprocess.run([str(ZSH), "-c", f"chmod +x '{stub.as_posix()}'"], check=True, env=self.env)

    def wrapper(self, *args, **env):
        # MSYS2 的 zsh 在 Windows->POSIX argv 转换时会吃掉含引号/花括号的参数(实测 JSON 变空串),
        # 所以把命令写进 .zsh 文件再跑, 让 zsh 自己解析引号 —— 测的是包装器逻辑本身。
        script = self.home / "run.zsh"
        quoted = " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)
        script.write_text(f"exec '{str(WIN / 'hub-wrapper_win.sh').replace(chr(92), '/')}' {quoted}\n")
        out = subprocess.check_output([str(ZSH), str(script)], text=True, env=self.env | env)
        return out.rstrip("\0").split("\0")

    def test_settings_and_prompts(self):
        prompt = 'Explain --hub and {"modelProvider":"gemini"}'
        setting = '{"modelProvider": "gemini","other":{"modelProvider":"gemini"}}'
        for args in (["-p", prompt], ["--prompt", "--hub"], ["--", "--hub"], ["--settings", "config.json"]):
            self.assertEqual(self.wrapper(*args), ["512K", "", "", *args])
        (self.config / "agy-gateway.env").write_text("AGY_LLM_GATEWAY_MODELS=gemini-4-carbon-high\n")
        for args in (["--settings", setting], ["--settings=" + setting]):
            for mode in ("", "on"):
                _, models, url, *actual = self.wrapper(*args, "-p", prompt, AGY_LOCAL_GATEWAY=mode)
                self.assertEqual(models, "gemini-4-carbon-high")
                self.assertTrue(url)
                self.assertEqual(actual[-2:], ["-p", prompt])
                self.assertEqual(json.loads(actual[-3].removeprefix("--settings=")),
                                 {"modelProvider": "", "other": {"modelProvider": "gemini"}})
            self.assertEqual(self.wrapper(*args, AGY_LOCAL_GATEWAY="off"), ["512K", "", "", *args])

    def test_gateway_model_selection(self):
        settings = '{"modelProvider":"gemini","model":"gpt-6.3-astra(high)"}'
        args = self.wrapper("--settings", settings)[3:]
        self.assertEqual(args[0], "--model=gpt-6.3-astra(high)")
        for override in (["--model", "gemini-4-carbon-high"], ["--model=gemini-4-carbon-high"]):
            args = self.wrapper("--settings", settings, *override)[3:]
            self.assertEqual(args[0], "--settings")
            self.assertEqual(args[2:], override)

    def test_compaction_policy(self):
        config = self.config / "antigravity-cli/agy-neo.conf"
        config.parent.mkdir()
        for value in ("", "off", "default", "0"):
            config.write_text(f"AUTO_COMPACT_WINDOW={value}\n")
            self.assertEqual(self.wrapper("--version")[0], "off")
            self.assertEqual(self.wrapper("--version", AGY_CLI_AUTO_COMPACT_OVERRIDE="80%")[0], "80%")

    def test_actual_usage_against_active_window(self):
        # CLI 的估算(12,800)和真实 prompt 用量(153,600)未必一致; 状态栏按真实用量算百分比。
        for version, ceiling, expected in (("1.5.28", 1048576, "30%"), ("1.5.30", 512000, "30%"),
                                           ("1.5.30", 256000, "60%"), ("1.5.30", 838860, "18%")):
            payload = {"version": version, "context_window": {
                "total_input_tokens": 12800, "context_window_size": 1048576,
                "used_percentage": 12800 * 100 / ceiling,
                "current_usage": {"input_tokens": 152600, "cache_read_input_tokens": 1000},
            }}
            out = subprocess.check_output([str(ZSH), str(WIN / "statusline_win.sh")],
                                          input=json.dumps(payload), text=True, env=self.env)
            self.assertIn(expected, re.sub(r"\x1b\[[0-9;]*m", "", out))

    def test_statusline_renders_windows_theme_without_defaults(self):
        # 空 HOME 下不崩、有输出(NATIVE_WIN 反推 / 注册表探明暗都走 fallback)
        out = subprocess.check_output([str(ZSH), str(WIN / "statusline_win.sh")],
                                      input=json.dumps({"version": "1.5.30"}), text=True, env=self.env)
        self.assertTrue(re.sub(r"\x1b\[[0-9;]*m", "", out).strip())


class AcpModelTests(unittest.TestCase):
    def test_acp_uses_a_base_model_and_separate_effort(self):
        self.assertEqual(normalize_model("gemini-4-neon-xhigh"), "gemini-4-neon")
        self.assertEqual(normalize_model("gemini-4-carbon-medium"), "gemini-4-carbon")


if __name__ == "__main__":
    unittest.main()
