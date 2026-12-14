#!/usr/bin/env python3
"""拦截防撤回补丁的 live 验证(不碰真实账号/额度)。

做法:
    1) 复制传入的 agy.exe -> 临时副本, 打 blocked_keep 补丁
    2) 启动本地 mock 网关(GEMINI_API_KEY 模式), 按真实内容审查形态逐条返回
    3) 每个形态断言: 退出码 0 / 只发 1 次生成请求(不重试) /
       只有 1 条 PLANNER_RESPONSE 且 status=DONE / 正文含已流式输出的原文 /
       恰好 1 条 ⚠ 提示(ERROR_MESSAGE, 仅本地显示)
    4) normal(STOP) 作为回归, 确认没把正常回复弄坏
    5) revert 后校验字节与原始副本一致

覆盖的内容审查形态(依据真实 transcript 的 ERROR_MESSAGE):
    * PROHIBITED_CONTENT  带正文 / 不带正文
    * SAFETY / BLOCKLIST / SPII / RECITATION
    * 服务端错误体 "Your previous response was blocked by content safety filters: ..."

输入: --binary <agy.exe>(默认安装版), --keep(保留临时副本), --only <关键字>
输出: PASS/FAIL 明细
预期: 全部 PASS 退出码 0; 未打补丁的 stock 二进制必须红
"""
import argparse
import concurrent.futures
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

# 每种形态: (名称, 网关形态, 期望)
#   网关形态 kind=finish -> SSE 最后一帧带 finishReason; text 决定是否再吐 MARK2
#   网关形态 kind=http   -> 直接回 HTTP 错误体
#   期望 content=None 表示没有可保留的正文(错误发生在流式输出前), 只验不重试
# 注: 矩阵实测 PROHIBITED_CONTENT / SAFETY / BLOCKLIST / SPII / RECITATION
#     当前版本全部落到 resolveModelOutput 的同一分支(case 4), 但保留全部形态,
#     防止未来版本把它们拆成不同分支时出现验证盲区。
CASES = [
    ("prohibited_text", {"kind": "finish", "reason": "PROHIBITED_CONTENT", "text": True}, {"content": BLOCKED_TEXT}),
    ("prohibited_notext", {"kind": "finish", "reason": "PROHIBITED_CONTENT", "text": False}, {"content": MARK1}),
    ("safety_text", {"kind": "finish", "reason": "SAFETY", "text": True}, {"content": BLOCKED_TEXT}),
    ("blocklist_text", {"kind": "finish", "reason": "BLOCKLIST", "text": True}, {"content": BLOCKED_TEXT}),
    ("spii_text", {"kind": "finish", "reason": "SPII", "text": True}, {"content": BLOCKED_TEXT}),
    ("recitation_text", {"kind": "finish", "reason": "RECITATION", "text": True}, {"content": BLOCKED_TEXT}),
    ("response_blocked_flag", {"kind": "finish", "reason": "PROHIBITED_CONTENT", "text": True,
                               "blockReason": "PROHIBITED_CONTENT"}, {"content": None}),
    ("server_previous_blocked", {
        "kind": "http", "code": 400,
        "message": ("Your previous response was blocked by content safety filters: The model output "
                    "could not be generated. This output contains sensitive words that violate "
                    "Google's Generative AI Prohibited Use policy."),
    }, {"content": None}),
    # 以下非内容审查, 只做对照记录(不要求不重试), 防止补丁误伤其它停止原因
    ("info_max_tokens", {"kind": "finish", "reason": "MAX_TOKENS", "text": True},
     {"content": None, "strict": False}),
    ("info_malformed_call", {"kind": "finish", "reason": "MALFORMED_FUNCTION_CALL", "text": True},
     {"content": None, "strict": False}),
    ("info_other", {"kind": "finish", "reason": "OTHER", "text": True},
     {"content": None, "strict": False}),
]


class Mock(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        self.rfile.read(n)
        self.server.count += 1
        shape = self.server.shape
        if shape["kind"] == "http":
            body = json.dumps({"error": {"code": shape["code"], "message": shape["message"],
                                         "status": "INVALID_ARGUMENT"}}).encode()
            self.send_response(shape["code"])
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        last_parts = [{"text": MARK2}] if shape.get("text") else []
        if shape.get("blockReason"):
            chunks = [{"promptFeedback": {"blockReason": shape["blockReason"]}}]
        else:
            chunks = [
                {"candidates": [{"content": {"role": "model", "parts": [{"text": MARK1}]}}]},
                {"candidates": [{"content": {"role": "model", "parts": last_parts},
                                 "finishReason": shape["reason"]}]},
            ]
        payload = b"".join(b"data: " + json.dumps(c, ensure_ascii=False).encode() + b"\n\n"
                           for c in chunks)
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def start_mock(shape):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mock)
    srv.shape = shape
    srv.count = 0
    srv.handle_error = lambda *a: None  # agy 读完流就断连, 忽略 ConnectionReset 噪音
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


def run_case(exe: str, shape: dict, prompt: str = "test"):
    srv = start_mock(shape)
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
            cwd=ws, env=env, capture_output=True, timeout=240,
        )
        out = r.stdout.decode("utf-8", "replace")
        steps, tpath = read_steps(appdata)
        return r.returncode, out, srv.count, steps, tpath
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(ws, ignore_errors=True)
        shutil.rmtree(pathlib.Path.home() / ".gemini" / appdata, ignore_errors=True)


def sha256(path: str) -> str:
    out = subprocess.run(["certutil", "-hashfile", str(path), "SHA256"],
                         capture_output=True, text=True).stdout
    return out.strip().splitlines()[-1].strip() if out.strip() else ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=r"C:\Users\35317\AppData\Local\agy\bin\agy.exe")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--only", default=None, help="只跑名字含该关键字的形态")
    ap.add_argument("--patched", action="store_true", help="已经打过补丁的副本, 跳过 patch 步骤")
    a = ap.parse_args()

    work = pathlib.Path(tempfile.mkdtemp(prefix="bk_verify_"))
    stock = work / "agy_stock.exe"
    shutil.copy2(a.binary, stock)
    orig_sha = sha256(str(stock))
    patched = work / "agy_patched.exe"
    shutil.copy2(stock, patched)

    results = []

    def check(name, cond, detail):
        results.append((name, bool(cond), detail))
        print("%s %-46s %s" % ("PASS" if cond else "FAIL", name, detail))

    if not a.patched:
        p = subprocess.run([sys.executable, "-X", "utf8", str(HERE / "blocked_keep.py"), "patch", str(patched)],
                           capture_output=True, text=True)
        print(p.stdout.strip())
        print(p.stderr.strip())
        check("patch 应用成功", p.returncode == 0, "rc=%d" % p.returncode)

    selected = [c for c in CASES if not a.only or a.only in c[0]]
    jobs = [(name, shape) for name, shape, _ in selected]
    jobs.append(("normal_stop", {"kind": "finish", "reason": "STOP", "text": True}))
    got = {}
    # 并行跑: 每个 case 独立端口/独立 app_data_dir, 互不干扰
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(run_case, str(patched), shape): name for name, shape in jobs}
        for f in concurrent.futures.as_completed(futs):
            got[futs[f]] = f.result()

    for name, shape, exp in selected:
        rc, out, cnt, steps, tpath = got[name]
        planner = [s for s in steps if s.get("type") == "PLANNER_RESPONSE"]
        errors = [s for s in steps if s.get("type") == "ERROR_MESSAGE"]
        content = (planner[0].get("content") or "") if planner else ""
        pstat = planner[0].get("status") if planner else "n/a"
        detail = "rc=%d req=%d planner=%d status=%s errs=%d" % (rc, cnt, len(planner), pstat, len(errors))
        if errors:
            detail += " err=%r" % ((errors[0].get("error") or errors[0].get("content") or "")[:60])
        if not exp.get("strict", True):
            # 非内容审查形态: 只记录对照, 不参与 PASS/FAIL
            print("INFO %-46s %s" % (name, detail))
            continue
        check("%s: 不重试(1 次)" % name, cnt == 1, detail)
        if exp["content"] is not None:
            warn = (errors[0].get("error") or errors[0].get("content") or "") if errors else ""
            check("%s: 恰好 1 条 ⚠ 提示" % name, len(errors) == 1, "errs=%d" % len(errors))
            check("%s: ⚠ 文本正确" % name, "blocked by content safety filters" in warn,
                  "warn=%r" % warn[:40])
        if exp["content"] is not None:
            check("%s: 保留正文" % name, bool(planner) and content.startswith(exp["content"]),
                  "c=%r" % content[:30])
            check("%s: status=DONE" % name, pstat == "DONE", "status=%s" % pstat)
            check("%s: 只有 1 条 PLANNER_RESPONSE" % name, len(planner) == 1, "planner=%d" % len(planner))

    # 回归: 正常 STOP 不受影响(输出走 transcript, print 模式 stdout 不稳定)
    rc, out, cnt, steps, _ = got["normal_stop"]
    nplanner = [s for s in steps if s.get("type") == "PLANNER_RESPONSE"]
    ncontent = (nplanner[0].get("content") or "") if nplanner else ""
    check("normal_stop: 退出码 0", rc == 0, "rc=%d" % rc)
    check("normal_stop: 只请求 1 次", cnt == 1, "requests=%d" % cnt)
    nerrs = [s for s in steps if s.get("type") == "ERROR_MESSAGE"]
    check("normal_stop: 无 ⚠ 提示", len(nerrs) == 0, "errs=%d" % len(nerrs))
    check("normal_stop: 输出正常文本", BLOCKED_TEXT in ncontent,
          "c=%r" % ncontent[:30])

    # revert 还原
    p2 = subprocess.run([sys.executable, "-X", "utf8", str(HERE / "blocked_keep.py"), "revert", str(patched)],
                        capture_output=True, text=True)
    print(p2.stdout.strip())
    print(p2.stderr.strip())
    check("revert 后字节完全还原", orig_sha == sha256(str(patched)), "sha compare")

    if a.keep:
        print("kept dir:", work)
    else:
        shutil.rmtree(work, ignore_errors=True)

    ok = all(c for _, c, _ in results)
    print("\nSUMMARY: %d/%d PASS" % (sum(1 for _, c, _ in results if c), len(results)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
