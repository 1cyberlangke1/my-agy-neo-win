#!/usr/bin/env python3
"""动态验证 workEfficientlyReminderHook_nil(B): 智能 recorder 第一次返回 functionCall,
强制 agent 走一轮工具调用, 第二次请求里检查是否注入 <SYSTEM_MESSAGE> Reminder: work efficiently。

对比 stock(应注入 reminder) vs patched(不应注入)。不消耗真实额度。

原理:
  - agy --print 下, 模型响应带 functionCall -> agent 执行工具 -> 再发一次请求(带工具结果)
  - 单工具轮后 prehooks.newWorkEfficientlyReminderHook.func1 可能被触发
    -> runInvocationHooks 把它返回的 InvocationHookResult 作为 <SYSTEM_MESSAGE> 注入下一次请求
  - 补丁让 func1 恒返回 (nil,nil) -> runInvocationHooks 的 test rax;jne 跳过 -> 无注入
"""
from __future__ import annotations
import http.server, json, os, pathlib, subprocess, sys, tempfile, threading

sys.path.insert(0, r"D:\Git_Repository\agy-neo\win")

REMINDER = "Reminder: work efficiently"

class SmartRecorder(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_): pass
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        self.server.reqs.append(json.loads(body))
        n = len(self.server.reqs)
        # reminderGap 数当前 turn 的工具调用轮数, 需落在 [2,6) 才构造提醒;
        # isSingleToolCallTurn 要求最后一轮恰好一个工具调用。构造 2 轮工具调用 + 第3轮文本收尾。
        if n <= 2:
            # 第1、2 次: 工具调用(single tool call)。
            chunk1 = {"candidates": [{"content": {"role": "model", "parts": [
                {"functionCall": {"name": "read_file", "args": {"Path": "README.md"}}}
            ]}, "index": 0}]}
            chunk2 = {"candidates": [{"finishReason": "STOP", "index": 0}]}
        else:
            # 第3次起: 文本结束 turn。
            chunk1 = {"candidates": [{"content": {"role": "model", "parts": [{"text": "done"}]}, "index": 0}]}
            chunk2 = {"candidates": [{"finishReason": "STOP", "index": 0}]}
        raw = ("data: " + json.dumps(chunk1) + "\n\n" + "data: " + json.dumps(chunk2) + "\n\n").encode()
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def run(binary: pathlib.Path):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SmartRecorder)
    srv.reqs = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGY_LLM_GATEWAY_")}
    env.update(GEMINI_API_KEY="capture", GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{srv.server_port}",
               AGY_CLI_DISABLE_AUTO_UPDATE="true", AGY_CLI_WORK_EFFICIENTLY="true")
    with tempfile.TemporaryDirectory(prefix="agyrem_") as ws:
        pathlib.Path(ws, "README.md").write_text("hello world\n")
        proc = subprocess.run([str(binary), f"--app_data_dir=.capture-state-win",
                               "--settings", json.dumps({"modelProvider": "gemini"}), "--print",
                               "Read README.md then say done"], cwd=ws, env=env, capture_output=True, text=True, timeout=120)
    srv.shutdown(); srv.server_close()
    found = []
    for i, req in enumerate(srv.reqs):
        blob = json.dumps(req, ensure_ascii=False)
        if REMINDER in blob or "SYSTEM_MESSAGE" in blob:
            found.append(i)
    return len(srv.reqs), found, proc.stderr[-600:]


def main() -> int:
    stock, patched = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    ns, fs, es = run(stock)
    np, fp, ep = run(patched)
    print(f"stock:   requests={ns} reminder/SYSTEM_MESSAGE in requests {fs}")
    print(f"patched: requests={np} reminder/SYSTEM_MESSAGE in requests {fp}")
    if es.strip(): print("stock stderr tail:", es[-300:])
    if ep.strip(): print("patched stderr tail:", ep[-300:])
    # 判定: 需 stock 至少触发一次 reminder; patched 不触发; 且两边都成功走到第2轮(请求数>=2)。
    ok = ns >= 2 and np >= 2 and bool(fs) and not fp
    print(f"\nB 断言: {'PASS' if ok else 'INCONCLUSIVE'}")
    return 0 if ok else 2

if __name__ == "__main__":
    raise SystemExit(main())
