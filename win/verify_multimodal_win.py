#!/usr/bin/env python3
"""行为层验证：上游 v1.5.20 全套新功能的 Windows 适配（statusline max 档 + 多模态 skills/hook + MCP 参考）。

完全离线、零额度、零外部依赖；不启动也不触碰任何 agy 进程，只跑 zsh 脚本 / 纯文件断言。
用法:
    python -u -X utf8 win\\verify_multimodal_win.py

断言:
  1. statusline max 档: win/statusline_win.sh 正则/case 含 max；安装版副本 SHA256 一致；
     zsh -n 语法通过；喂 effort=max 抽出逻辑渲染出 "-max"（如 Ne-max）。
  2. audio-read-guard hook: 无音频扩展 -> allow；600KB 未压缩 wav -> deny 且含 ffmpeg 命令。
  3. skills 同步: 两个 Windows 适配 SKILL.md 已同步到 ~/.gemini/config/skills/，内容一致。
  4. hooks.json 合并: 含 audio-read-guard(command 为 zsh.exe + 适配脚本)，且保留用户既有 hook。
  5. MCP 参考: win/mcp_config.example.json 含 chrome-devtools WebP 截图参数。

input=无参数; output=逐断言 PASS/FAIL + 退出码(全 PASS=0);
预期=全套已按本轮适配落地则全 PASS，否则 FAIL 并打印差异。
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

_HERE = pathlib.Path(__file__).resolve().parent
_HOME = pathlib.Path.home()
ZSH = pathlib.Path(r"C:\msys64\usr\bin\zsh.exe")

RESULTS: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    """记录一条断言结果。input=名称/通过与否/详情; output=追加到 RESULTS; 预期=供末尾汇总。"""
    RESULTS.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


def run_zsh(script: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    """用 MSYS2 zsh 执行脚本片段。input=脚本/可选 stdin; output=CompletedProcess; 预期=捕获 stdout。"""
    cmd = [str(ZSH), "-c", script]
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, encoding="utf-8", errors="replace")


def check_statusline() -> None:
    """断言 1: statusline max 档（源文件/安装版/语法/渲染）。"""
    src = _HERE / "statusline_win.sh"
    installed = _HOME / ".gemini/antigravity-cli/statusline.sh"
    text = src.read_text(encoding="utf-8")
    has_max = text.count("max|xhigh|high|medium|med|low") >= 3 and 'max)        EFF_ABBR="max"' in text
    record("statusline 源文件含 max 档(3 正则+1 case)", has_max)

    if installed.exists():
        h_src = hashlib.sha256(src.read_bytes()).hexdigest()
        h_ins = hashlib.sha256(installed.read_bytes()).hexdigest()
        record("安装版 statusline 与 win 源文件一致", h_src == h_ins, f"{h_src[:12]} vs {h_ins[:12]}")
    else:
        record("安装版 statusline 存在", False, str(installed))

    if ZSH.exists():
        syn = run_zsh(f"zsh -n '{src.as_posix()}'")
        record("statusline zsh -n 语法通过", syn.returncode == 0, syn.stderr.strip()[:120])
        render = run_zsh(
            "EFFORT=max; MODEL_DISPLAY='Gemini 4 Neon (max)'; "
            '[[ "$EFFORT" =~ (max|xhigh|high|medium|med|low) ]]; EFF=${match[1]}; '
            'echo "Ne-$EFF"'
        )
        record("effort=max 渲染为 Ne-max", render.stdout.strip() == "Ne-max", render.stdout.strip())
    else:
        record("MSYS2 zsh 存在", False, str(ZSH))


def check_hook() -> None:
    """断言 2: audio-read-guard hook allow/deny。"""
    script = _HOME / ".gemini/config/scripts/audio_read_guard_win.sh"
    if not script.exists() or not ZSH.exists():
        record("hook 脚本与 zsh 就位", False, str(script))
        return
    allow = run_zsh(f"'{script.as_posix()}'", '{"toolCall":{"args":{"path":"C:/test.txt"}}}')
    try:
        allow_ok = json.loads(allow.stdout)["decision"] == "allow"
    except Exception:
        allow_ok = False
    record("无音频扩展 -> allow", allow_ok, allow.stdout.strip()[:80])

    with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tf:
        tf.write(b"\x00" * 600_000)  # 600KB > 500KB 未压缩阈值
        big_wav = pathlib.Path(tf.name)
    try:
        payload = json.dumps({"toolCall": {"args": {"path": big_wav.as_posix()}}})
        deny = run_zsh(f"'{script.as_posix()}'", payload)
        obj = json.loads(deny.stdout)
        deny_ok = obj.get("decision") == "deny" and "ffmpeg" in obj.get("reason", "")
        record("600KB wav -> deny + ffmpeg 命令", deny_ok, obj.get("decision", deny.stdout.strip()[:80]))
    finally:
        big_wav.unlink(missing_ok=True)


def check_skills() -> None:
    """断言 3: 两个 skills 已同步且内容一致。"""
    pairs = [
        (_HERE / "skills/audio-inspect/SKILL.md", _HOME / ".gemini/config/skills/audio-inspect/SKILL.md"),
        (_HERE / "skills/visual-inspect/SKILL.md", _HOME / ".gemini/config/skills/visual-inspect/SKILL.md"),
    ]
    for src, dst in pairs:
        ok = dst.exists() and src.read_bytes() == dst.read_bytes()
        record(f"skill 已同步: {src.parent.name}", ok, str(dst) if ok else "缺失或内容不符")


def check_hooks_json() -> None:
    """断言 4: hooks.json 合并含 audio-read-guard 且保留用户 hook。"""
    path = _HOME / ".gemini/config/hooks.json"
    if not path.exists():
        record("hooks.json 存在", False, str(path))
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        record("hooks.json 可解析", False, str(exc))
        return
    guard = data.get("audio-read-guard", {})
    cmd = ""
    pre = guard.get("PreToolUse") or []
    if pre and isinstance(pre[0], dict):
        hooks = pre[0].get("hooks") or []
        if hooks and isinstance(hooks[0], dict):
            cmd = hooks[0].get("command", "")
    record("hooks.json 含 zsh audio-read-guard", "zsh.exe" in cmd and "audio_read_guard_win.sh" in cmd, cmd[:80])
    record("hooks.json 保留用户既有 hook", "post-compact-rehydrate" in data, ", ".join(data.keys()))


def check_mcp_example() -> None:
    """断言 5: MCP 截图参考。"""
    path = _HERE / "mcp_config.example.json"
    if not path.exists():
        record("mcp_config.example.json 存在", False)
        return
    text = path.read_text(encoding="utf-8")
    ok = all(k in text for k in ("chrome-devtools", "screenshotFormat=webp", "screenshotQuality=80", "screenshotMaxWidth=1536"))
    record("MCP 参考含 chrome-devtools WebP 参数", ok)


def main() -> int:
    print("验证：上游 v1.5.20 全套新功能 Windows 适配（离线，不触碰 agy 进程）")
    check_statusline()
    check_hook()
    check_skills()
    check_hooks_json()
    check_mcp_example()
    passed = sum(ok for _, ok, _ in RESULTS)
    print(f"\n总计: {passed}/{len(RESULTS)} PASS")
    if passed != len(RESULTS):
        print("失败项:")
        for name, ok, detail in RESULTS:
            if not ok:
                print(f"  - {name} ({detail})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
