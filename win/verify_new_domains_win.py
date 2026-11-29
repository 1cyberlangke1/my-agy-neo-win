#!/usr/bin/env python3
"""行为层验证 v1.5.19 新语义域(work-efficiently / subagent-models): stock vs 补丁版 loopback 抓包对比。

不消耗真实额度(recorder 对请求返回 500)。用法:
    python -u -X utf8 win\\verify_new_domains_win.py <stock.exe> <patched.exe>

断言(基于抓到的最大 systemInstruction 的 agent turn 请求):
  A. workEfficientlyShouldInclude_false: AGY_CLI_WORK_EFFICIENTLY=true 时
     stock 系统提示词含 <work_efficiently>, 补丁版不含。
  C. subagentModelsGate_bypass: invoke_subagent 的 Model.enum 在补丁版
     含 stock 没有的显式下拉模型(如 'Gemini 4 Neon (XHigh)')。

B(workEfficientlyReminderHook_nil)为"单工具轮后"注入的提醒, recorder 返回 500
走不到第二轮, 无法在此脚本动态触发; 其证据见 references/windows-new-domains.md §2.2
(静态调用链 runInvocationHooks: call rcx -> test rax,rax -> jne 跳过 nil 结果)。

input=两个 agy.exe 路径; output=逐断言 PASS/FAIL + 退出码(全 PASS=0);
预期=补丁版生效则全 PASS, 否则 FAIL 并打印差异片段。
"""
from __future__ import annotations

import difflib
import json
import os
import pathlib
import sys
import tempfile

_HERE = pathlib.Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
import capture_prompt_win as cap  # noqa: E402

STOCK = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else None
PATCHED = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None


def grab(binary: pathlib.Path) -> tuple[str, dict, list[dict]]:
    """抓一次 turn; 返回 (主请求 path, 最大 systemInstruction 请求, 全部捕获请求)。"""
    server = __import__("http.server", fromlist=["ThreadingHTTPServer"]).ThreadingHTTPServer(
        ("127.0.0.1", 0), cap._Recorder
    )
    server.captured = []
    import threading

    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        import json as _json
        import os as _os
        import subprocess

        env = {k: v for k, v in _os.environ.items() if not k.startswith("AGY_LLM_GATEWAY_")}
        env.update(
            GEMINI_API_KEY="capture",
            GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{server.server_port}",
            AGY_CLI_DISABLE_AUTO_UPDATE="true",
            AGY_CLI_WORK_EFFICIENTLY="true",
        )
        with tempfile.TemporaryDirectory(prefix="agyverify_") as ws:
            subprocess.run(
                [str(binary), f"--app_data_dir={cap.STATE_SUBDIR}",
                 "--settings", _json.dumps({"modelProvider": "gemini"}),
                 "--print", "Say hi"],
                cwd=ws, env=env, capture_output=True, text=True, timeout=120,
            )
    finally:
        server.shutdown()
        server.server_close()
    reqs = [_json.loads(body) for path, body in server.captured if "GenerateContent" in path]
    if not reqs:
        raise RuntimeError("no generation request captured")
    main = max(reqs, key=lambda r: len(cap.system_text(r)))
    return "captured", main, reqs


def invoke_subagent_model_enum(reqs: list[dict]) -> list[str]:
    """遍历所有捕获请求, 取 invoke_subagent.Model.enum(可能在任一带完整 tools 的请求里)。"""
    best: list[str] = []
    for req in reqs:
        for t in req.get("tools", []):
            for fn in t.get("functionDeclarations", []):
                if fn.get("name") != "invoke_subagent":
                    continue
                # agy 用 parametersJsonSchema(draft 2020-12), 不是 parameters。
                par = fn.get("parametersJsonSchema") or fn.get("parameters") or {}
                enum = par.get("properties", {}).get("Model", {}).get("enum", []) or par.get("Model", {}).get("enum", [])
                if len(enum) > len(best):
                    best = list(enum)
    return best


def main() -> int:
    if not STOCK or not PATCHED:
        print(__doc__)
        return 2
    # 强制注入 <work_efficiently>, 让 stock 也有该段可比(上游非 OAuth 默认抑制)。
    os.environ["AGY_CLI_WORK_EFFICIENTLY"] = "true"

    a_path, a, a_reqs = grab(STOCK)
    b_path, b, b_reqs = grab(PATCHED)
    sa, sb = cap.system_text(a), cap.system_text(b)
    ea, eb = invoke_subagent_model_enum(a_reqs), invoke_subagent_model_enum(b_reqs)

    print("=" * 70)
    print("A. workEfficientlyShouldInclude_false")
    ok_a = ("<work_efficiently>" in sa) and ("<work_efficiently>" not in sb)
    print(f"   stock 含段={'<work_efficiently>' in sa}  patched 含段={'<work_efficiently>' in sb}  -> {'PASS' if ok_a else 'FAIL'}")
    if not ok_a:
        d = list(difflib.unified_diff(sa.splitlines(), sb.splitlines(), n=1))
        print("\n".join(d[:40]))

    print("=" * 70)
    print("C. subagentModelsGate_bypass")
    new_models = [m for m in eb if m not in ea]
    ok_c = bool(new_models) and len(eb) > len(ea)
    print(f"   stock enum={len(ea)}  patched enum={len(eb)}  新增={len(new_models)}  -> {'PASS' if ok_c else 'FAIL'}")
    if new_models:
        print("   新增显式模型:", ", ".join(new_models[:8]), "...")
    if not ok_c:
        print("   stock:", ea)
        print("   patched:", eb)

    print("=" * 70)
    print(f"结论: A={'PASS' if ok_a else 'FAIL'}  C={'PASS' if ok_c else 'FAIL'}  (B 见文档静态证据)")
    return 0 if (ok_a and ok_c) else 1


if __name__ == "__main__":
    raise SystemExit(main())
