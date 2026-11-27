#!/usr/bin/env python3
"""Windows wire 探针 (照搬 probe_agy.run_wire): 本地 mock recorder 抓 agy 的 API 请求体。
不消耗真实额度。对比 stock vs patched 的请求 JSON, 验证后端类补丁(如 #7b context window 上限)。
用法: python wire_agy_win.py <stock.exe> <patched.exe> [--model MODEL]
"""
import sys, os, json, tempfile, shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

# 复用 Windows 版本地 mock recorder (capture_prompt_win.py, 原作者逻辑 + 同盘符 state)
import capture_prompt_win as cp
from capture_prompt_win import run_scenario_with_path

MODELS = sys.argv[sys.argv.index("--model") + 1:] if "--model" in sys.argv else [
    "gemini-4-neon-high", "gemini-4-hydrogen-high",
]

def capture(binary, model):
    root = Path(tempfile.mkdtemp(prefix="agy-wire-win-"))
    work, state = root / "work", root / "state"
    work.mkdir()
    try:
        path, body = run_scenario_with_path(
            binary, work, ["--model", model], "say hi",
            state_subdir=cp.STATE_SUBDIR,
        )
        return path, body, work.resolve()
    finally:
        shutil.rmtree(root, ignore_errors=True)

def flat(obj, prefix=""):
    """把 JSON 摊平成 {路径: 值}, 便于 diff。"""
    out = {}
    if isinstance(obj, dict):
        for k, v in obj.items(): out.update(flat(v, f"{prefix}.{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:3]): out.update(flat(v, f"{prefix}[{i}]"))
    else:
        out[prefix] = obj
    return out

if __name__ == "__main__":
    stock, patched = Path(sys.argv[1]), Path(sys.argv[2])
    for model in MODELS:
        print(f"\n===== model={model} =====", flush=True)
        try:
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                fs = pool.submit(capture, stock, model), pool.submit(capture, patched, model)
                sp, sb, s_work = fs[0].result()
                pp, pb, p_work = fs[1].result()
        except Exception as e:
            print("  capture FAILED:", str(e)[:300], flush=True)
            continue
        print(f"  path stock  : {sp.split('?')[0]}", flush=True)
        print(f"  path patched: {pp.split('?')[0]}", flush=True)
        # 保存原始请求体, 供反复 diff 无需重跑 agy
        dump = Path(__file__).resolve().parent / ".cache" / "wire-win"
        dump.mkdir(parents=True, exist_ok=True)
        (dump / f"{model}-stock.json").write_text(json.dumps(sb, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        (dump / f"{model}-patched.json").write_text(json.dumps(pb, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
        # 规范化: 时间戳/UUID/workspace 用原作者的 normalize mask 掉, 只留真实站点差异
        na = cp.normalize(json.dumps(sb, ensure_ascii=False, sort_keys=True), s_work)
        nb = cp.normalize(json.dumps(pb, ensure_ascii=False, sort_keys=True), p_work)
        if na == nb:
            print("  请求体规范化后无差异", flush=True)
            continue
        a, b = json.loads(na), json.loads(nb)
        fa, fb = flat(a), flat(b)
        keys = sorted(set(fa) | set(fb))
        diffs = [(k, fa.get(k), fb.get(k)) for k in keys if fa.get(k) != fb.get(k)]
        for k, av, bv in diffs:
            av_s, bv_s = json.dumps(av, ensure_ascii=False), json.dumps(bv, ensure_ascii=False)
            print(f"  {k}:", flush=True)
            print(f"    stock  : {av_s[:300]}", flush=True)
            print(f"    patched: {bv_s[:300]}", flush=True)
