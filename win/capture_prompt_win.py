#!/usr/bin/env python3
"""Windows 版 capture_prompt 的核心: 本地 loopback recorder 抓 agy 发给模型的请求。
逻辑照搬原作者 capture_prompt.py, 唯一差异=app data dir 用固定相对名(避免 REPO/home 跨盘符)。
不消耗真实额度: recorder 对请求返回 500, turn 立即结束。
"""
from __future__ import annotations

import http.server
import json
import os
import re
import subprocess
import threading
from pathlib import Path

HOME = Path.home()
REPO = Path(__file__).resolve().parent.parent   # 仓库根(probe_agy_win 用 capture_prompt.REPO 找 check_agy_update.py 等)
STATE_SUBDIR = ".capture-state-win"   # 相对 ~/.gemini, 同盘符, 无跨盘符问题
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class _Recorder(http.server.BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        self.server.captured.append((self.path, body))  # type: ignore[attr-defined]
        self.send_response(500)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"error":{"code":500,"message":"captured","status":"INTERNAL"}}')

    do_GET = do_POST

    def log_message(self, *_: object) -> None:
        pass


def system_text(request: dict) -> str:
    return "".join(p.get("text", "") for p in request.get("systemInstruction", {}).get("parts", []))


def run_scenario_with_path(
    binary: Path,
    workspace: Path,
    extra_args: list[str],
    prompt: str,
    *,
    state_subdir: str = STATE_SUBDIR,
) -> tuple[str, dict]:
    """Run one `agy --print` turn against an isolated loopback recorder; return (path, main_request)."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    server.captured = []  # type: ignore[attr-defined]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    env = {k: v for k, v in os.environ.items() if not k.startswith("AGY_LLM_GATEWAY_")}
    env.update(
        GEMINI_API_KEY="capture",
        GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{server.server_port}",
        AGY_CLI_DISABLE_AUTO_UPDATE="true",
    )
    cmd = [
        str(binary),
        f"--app_data_dir={state_subdir}",
        "--settings", json.dumps({"modelProvider": "gemini"}),
        *extra_args,
        "--print", prompt,
    ]
    try:
        proc = subprocess.run(cmd, cwd=workspace, env=env, capture_output=True, text=True, timeout=120)
    finally:
        server.shutdown()
        server.server_close()

    requests = [(path, json.loads(body)) for path, body in server.captured if "GenerateContent" in path]
    if not requests:
        raise RuntimeError(f"no generation request captured; agy stderr tail:\n{proc.stderr[-1500:]}")
    # Background calls (titles, safety) carry short prompts; the agent turn has the largest.
    return max(requests, key=lambda r: len(system_text(r[1])))


def normalize(text: str, workspace: Path) -> str:
    """Replace per-run values so captures diff cleanly across runs."""
    for path in sorted({str(workspace), str(workspace.resolve())}, key=len, reverse=True):
        text = text.replace(path, "<workspace>")
    text = text.replace(str(HOME / ".gemini" / STATE_SUBDIR), "<appDataDir>")
    text = UUID_RE.sub("<uuid>", text)
    return re.sub(r"(The current local time is: )\S+", r"\1<local-time>", text)
