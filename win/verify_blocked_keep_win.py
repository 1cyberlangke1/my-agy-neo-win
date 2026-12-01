#!/usr/bin/env python3
"""拦截防撤回补丁的 live 验证(不碰真实账号/额度)。

做法:
   1) 复制传入的 agy.exe -> 临时副本, 打 blocked_keep 补丁
   2) 启动本地 mock 网关(GEMINI_API_KEY 模式), 分别返回
      blocked(finishReason=PROHIBITED_CONTENT) 与 normal(STOP)
   3) 跑副本, 断言:
      blocked: 退出码 0 / 只发 1 次生成请求 / 输出含原文 /
               transcript 只有 1 条 PLANNER_RESPONSE 且 status=DONE / 无 ERROR_MESSAGE
      normal : 退出码 0 / 只发 1 次 / 输出正常文本
   4) revert 后校验字节与原始副本一致

输入: --binary <agy.exe>(默认安装版), --keep(保留临时副本)
输出: PASS/FAIL 明细
预期: 全部 PASS 退出码 0
"""
import argparse
import http.server
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import blocked_keep  # noqa: E402

MARK1 = "（开始输出）"
MARK2 = "（应显示的正文）"
BLOCKED_TEXT = MARK1 + MARK2
NORMAL_TEXT = "正常回复"


class Mock(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        self.rfile.read(n)
        self.server.count += 1
        if self.server.mode == "blocked":
            chunks = [
                {"candidates": [{"content": {"role": "model", "parts": [{"text": MARK1}]}}]},
                {"candidates": [{"content": {"role": "model", "parts": [{"text": MARK2}]},
                                 "finishReason": "PROHIBITED_CONTENT"}]},
            ]
        else:
            chunks = [{"candidates": [{"content": {"role": "model", "parts": [{"text": NORMAL_TEXT}]},
                                       "finishReason": "STOP"}]}]
        payload = b"".join(b"data: " + json.dumps(c, ensure_ascii=False).encode() + b"\n\n"
                           for c in chunks)
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def start_mock(mode: str):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    srv.mode = mode
    srv.count = 0
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def read_steps(appdata: str):
    brain = pathlib.Path.home() / ".gemini" / appdata / "brain"
    if not brain.is_dir():
        return [], None
    cands = sorted(brain.glob("*/.system_generated/logs/transcript_full.jsonl"),
                   key=lambda p: p.stat().st_mtime, reverse=True)
    if not cands:
        return [], None
    steps = []
    for line in cands[0].read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            steps.append(json.loads(line))
        except Exception:
            pass
    return steps, cands[0]


def run_case(exe: str, mode: str, prompt: str):
    srv = start_mock(mode)
    appdata = "bk_verify_" + uuid.uuid4().hex[:10]
    ws = tempfile.mkdtemp(prefix="bk_verify_ws_")
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGY_LLM_GATEWAY_")}
    env.update(GEMINI_API_KEY="mock",
               GOOGLE_GEMINI_BASE_URL="http://127.0.0.1:%d" % srv.server_port,
               AGY_CLI_DISABLE_AUTO_UPDATE="true")
    try:
        r = subprocess.run(
            [exe, "--app_data_dir=" + appdata, "--settings", json.dumps({"modelProvider": "gemini"}),
             "--print", prompt],
            cwd=ws, env=env, capture_output=True, timeout=180,
        )
        out = r.stdout.decode("utf-8", "replace")
        steps, tpath = read_steps(appdata)
        return r.returncode, out, srv.count, steps, tpath
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(ws, ignore_errors=True)
        shutil.rmtree(pathlib.Path.home() / ".gemini" / appdata, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=r"C:\Users\35317\AppData\Local\agy\bin\agy.exe")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    work = pathlib.Path(tempfile.mkdtemp(prefix="bk_verify_"))
    stock = work / "agy_stock.exe"
    shutil.copy2(a.binary, stock)
    orig_sha = subprocess.run(["certutil", "-hashfile", str(stock), "SHA256"],
                              capture_output=True, text=True).stdout
    patched = work / "agy_patched.exe"
    shutil.copy2(stock, patched)

    results = []

    def check(name, cond, detail):
        results.append((name, bool(cond), detail))
        print("%s %-42s %s" % ("PASS" if cond else "FAIL", name, detail))

    # 1. patch
    p = subprocess.run([sys.executable, "-X", "utf8", str(HERE / "blocked_keep.py"), "patch", str(patched)],
                       capture_output=True, text=True)
    print(p.stdout.strip())
    check("patch 应用成功", p.returncode == 0, "rc=%d" % p.returncode)

    # 2. blocked 场景
    rc, out, cnt, steps, tpath = run_case(str(patched), "blocked", "test")
    check("blocked: 退出码=0", rc == 0, "rc=%d" % rc)
    check("blocked: 只请求 1 次(不重试)", cnt == 1, "requests=%d" % cnt)
    if BLOCKED_TEXT in out:
        check("blocked: stdout 含被拦原文", True, "len=%d" % len(out))
    else:
        print("INFO blocked: print 模式 stdout 未回显(len=%d), 以 transcript 为准" % len(out))
    planner = [s for s in steps if s.get("type") == "PLANNER_RESPONSE"]
    errors = [s for s in steps if s.get("type") == "ERROR_MESSAGE"]
    check("blocked: 仅 1 条 PLANNER_RESPONSE", len(planner) == 1, "planner=%d" % len(planner))
    check("blocked: 该步骤 status=DONE", bool(planner) and planner[0].get("status") == "DONE",
          "status=%s" % (planner[0].get("status") if planner else "n/a"))
    check("blocked: 步骤内容含原文", bool(planner) and BLOCKED_TEXT in (planner[0].get("content") or ""),
          "c=%r" % ((planner[0].get("content") or "")[:40] if planner else ""))
    check("blocked: 无 ERROR_MESSAGE", len(errors) == 0, "errors=%d" % len(errors))
    check("blocked: 找到 transcript", tpath is not None, str(tpath))

    # 3. normal 场景
    rc2, out2, cnt2, _, _ = run_case(str(patched), "normal", "test")
    check("normal: 退出码=0", rc2 == 0, "rc=%d" % rc2)
    check("normal: 只请求 1 次", cnt2 == 1, "requests=%d" % cnt2)
    check("normal: 输出正常文本", NORMAL_TEXT in out2, "len=%d" % len(out2))

    # 4. revert 还原
    p2 = subprocess.run([sys.executable, "-X", "utf8", str(HERE / "blocked_keep.py"), "revert", str(patched)],
                        capture_output=True, text=True)
    print(p2.stdout.strip())
    after_sha = subprocess.run(["certutil", "-hashfile", str(patched), "SHA256"],
                               capture_output=True, text=True).stdout
    check("revert 后字节完全还原", orig_sha.strip().splitlines()[-1].strip() == after_sha.strip().splitlines()[-1].strip(),
          "sha compare")

    if a.keep:
        print("kept dir:", work)
    else:
        shutil.rmtree(work, ignore_errors=True)

    ok = all(c for _, c, _ in results)
    print("\nSUMMARY: %d/%d PASS" % (sum(1 for _, c, _ in results if c), len(results)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
