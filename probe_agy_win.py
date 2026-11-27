#!/usr/bin/env python3
"""Windows TUI 行为探针 (照搬 probe_agy.py, 自包含)。
本地 mock Gemini server (标准库) 让 agy 的请求全打到本地 -> 不消耗真实额度。
pywinpty 驱动 agy.exe TUI; 后台读线程 + queue 收输出(无 sleep 轮询); Screen 解析 VT100 成快照。
input=两份 exe(原版/补丁版); output=两份快照目录, 供 diff。
用法: python probe_agy_win.py <stock.exe> <patched.exe> <outdir> [--fast]
"""
import sys, os, re, json, time, shutil, tempfile, http.server, threading, socket, queue
from pathlib import Path
from winpty import PtyProcess

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

COLS, ROWS = 110, 60
THOUGHTS = (
    "**Weighing the greeting**\n\nThe user said hello, so a short reply fits.",
    "\n\nSecond paragraph: mention one command so inline code shows.",
)
ANSWER = "Hello. Run `ls` to list files.\n\nSecond paragraph of the answer."
# (name, keys, wait秒); --fast 时 wait 统一压缩
# Windows onboarding: ToS 页(\r,\r,↓,→,\r) 后到信任页(默认 Yes), 只 \r 确认, 不再按箭头
ONBOARDING = [("", "\r", 1.5), ("", "\r", 0.8), ("", "\x1b[B", 0.6), ("", "\x1b[C", 0.6),
              ("", "\r", 2.5), ("start", "\r", 4.0)]
SCENARIO = [
    ("typed", "hello", 0.8), ("thinking", "\r", 3.8), ("done", "", 6.0),
    ("model", "/model\r", 2.5), ("model-context", "\t", 1.0),
    ("model-closed", "\x1b", 1.0), ("context", "/context\r", 2.5),
]
FAST = "--fast" in sys.argv
SCALE = 0.25 if FAST else 1.0
THINK_GAP = 0.4 if FAST else 2.5   # mock 两次 thought 之间的间隔

# --- VT100 屏幕解析 (照搬 probe_agy.Screen) -------------------------------------
_CSI = re.compile(r"\x1b\[([?>=<]?)([0-9;:]*)[ -/]*([@-~])")
_STRING = re.compile(r"\x1b[\]P_^][^\x07\x1b]*(?:\x07|\x1b\\)")
_SGR_FLAGS = {1: "bold", 2: "faint", 3: "italic", 4: "underline", 7: "reverse"}
_SGR_RESETS = {22: ("bold", "faint"), 23: ("italic",), 24: ("underline",), 27: ("reverse",), 39: ("fg",), 49: ("bg",)}
_BLANK = (" ", "")

class Screen:
    def __init__(self):
        self.grid = [[_BLANK] * COLS for _ in range(ROWS)]
        self.row = self.col = 0
        self.attrs = {}
        self.pending = ""
    def _style(self):
        return ",".join(k if v is True else f"{k}={v}" for k, v in sorted(self.attrs.items()))
    def _erased(self):
        return (" ", self._style()) if "bg" in self.attrs else _BLANK
    def _line_feed(self):
        if self.row == ROWS - 1:
            self.grid.pop(0); self.grid.append([_BLANK] * COLS)
        else:
            self.row += 1
    def _sgr(self, params):
        i = 0
        while i < len(params):
            p = params[i]
            if p == 0: self.attrs = {}
            elif p in _SGR_FLAGS: self.attrs[_SGR_FLAGS[p]] = True
            elif p in _SGR_RESETS:
                for key in _SGR_RESETS[p]: self.attrs.pop(key, None)
            elif p in (38, 48) and i + 2 < len(params):
                key = "fg" if p == 38 else "bg"
                if params[i + 1] == 5: self.attrs[key] = str(params[i + 2]); i += 2
                else: self.attrs[key] = "#%02x%02x%02x" % tuple(params[i + 2 : i + 5]); i += 4
            elif 30 <= p <= 37 or 90 <= p <= 97: self.attrs["fg"] = str(p - 30 if p < 90 else p - 82)
            elif 40 <= p <= 47 or 100 <= p <= 107: self.attrs["bg"] = str(p - 40 if p < 100 else p - 92)
            i += 1
    def _csi(self, params, final):
        def n(k=0, default=1): return int(params[k]) if len(params) > k and params[k] else default
        if final == "m": self._sgr([int(p) if p else 0 for p in params] or [0]); return
        self.col = min(self.col, COLS - 1)
        if final in "Hf": self.row, self.col = min(ROWS, n(0)) - 1, min(COLS, n(1)) - 1
        elif final == "A": self.row = max(0, self.row - n())
        elif final == "B": self.row = min(ROWS - 1, self.row + n())
        elif final == "C": self.col = min(COLS - 1, self.col + n())
        elif final == "D": self.col = max(0, self.col - n())
        elif final == "G": self.col = min(COLS, n()) - 1
        elif final == "d": self.row = min(ROWS, n()) - 1
        elif final == "K":
            mode = n(0, 0)
            span = (self.col, COLS) if mode == 0 else (0, self.col + 1) if mode == 1 else (0, COLS)
            self.grid[self.row][span[0]:span[1]] = [self._erased()] * (span[1] - span[0])
        elif final == "X":
            end = min(COLS, self.col + n())
            self.grid[self.row][self.col:end] = [self._erased()] * (end - self.col)
        elif final == "J":
            mode = n(0, 0)
            if mode == 0:
                self.grid[self.row][self.col:] = [_BLANK] * (COLS - self.col)
                for r in range(self.row + 1, ROWS): self.grid[r] = [_BLANK] * COLS
            elif mode in (2, 3): self.grid = [[_BLANK] * COLS for _ in range(ROWS)]
        elif final == "L":
            for _ in range(n()): self.grid.insert(self.row, [_BLANK] * COLS); self.grid.pop()
        elif final == "M":
            for _ in range(n()): self.grid.pop(self.row); self.grid.append([_BLANK] * COLS)
        elif final == "S":
            for _ in range(n()): self.grid.pop(0); self.grid.append([_BLANK] * COLS)
    def feed(self, text):
        text, i = self.pending + text, 0
        while i < len(text):
            ch = text[i]
            if ch == "\x1b":
                if m := _CSI.match(text, i):
                    if not m.group(1): self._csi(m.group(2).replace(":", ";").split(";") if m.group(2) else [], m.group(3))
                    i = m.end()
                elif m := _STRING.match(text, i): i = m.end()
                elif i + 1 < len(text) and text[i + 1] not in "[]P_^": i += 3 if text[i + 1] in "()" else 2
                else: break
                continue
            if ch == "\r": self.col = 0
            elif ch == "\n": self._line_feed()
            elif ch == "\b": self.col = max(0, min(self.col, COLS - 1) - 1)
            elif ch == "\t": self.col = min(COLS - 1, (min(self.col, COLS - 1) // 8 + 1) * 8)
            elif ch >= " ":
                if self.col >= COLS: self.col = 0; self._line_feed()
                self.grid[self.row][self.col] = (ch, self._style()); self.col += 1
            i += 1
        self.pending = text[i:]
    def dump(self):
        out = []
        for cells in self.grid:
            text = "".join(c for c, _ in cells).rstrip()
            if not text and not any(style for _, style in cells): continue
            out.append(text)
            runs, start = [], 0
            for end in range(1, COLS + 1):
                if end == COLS or cells[end][1] != cells[start][1]:
                    if cells[start][1]: runs.append(f"[{cells[start][1]}]{''.join(c for c, _ in cells[start:end])!r}")
                    start = end
            if runs: out.append("      ~ " + " ".join(runs))
        return "\n".join(out) + "\n"

# --- 本地 mock Gemini (照搬, 时序可配) ------------------------------------------
class _Gemini(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *_): pass
    def _send(self, body, ct):
        self.send_response(200); self.send_header("content-type", ct)
        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self): self._send(b'{"models":[]}', "application/json")
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        stream = "streamGenerateContent" in self.path
        if not stream or len(body) < 20000:
            reply = json.dumps({"candidates": [{"content": {"role": "model", "parts": [{"text": "Greeting"}]}, "finishReason": "STOP"}],
                                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 1, "totalTokenCount": 11}}).encode()
            self._send(b"data: " + reply + b"\n\n" if stream else reply, "text/event-stream" if stream else "application/json")
            return
        self.send_response(200); self.send_header("content-type", "text/event-stream")
        self.send_header("connection", "close"); self.end_headers()
        def event(parts, **cand):
            data = {"candidates": [{"content": {"role": "model", "parts": parts}, **cand}]}
            if cand: data["usageMetadata"] = {"promptTokenCount": 41000, "candidatesTokenCount": 30, "thoughtsTokenCount": 25, "totalTokenCount": 41055}
            self.wfile.write(b"data: " + json.dumps(data).encode() + b"\n\n"); self.wfile.flush()
        for thought in THOUGHTS:
            event([{"text": thought, "thought": True}]); time.sleep(THINK_GAP)
        event([{"text": ANSWER}]); time.sleep(0.2)
        event([{"text": ""}], finishReason="STOP")
        self.close_connection = True

# --- TUI 驱动 -------------------------------------------------------------------
def _state_subdir(state_dir):
    # agy 要求 --app_data_dir 相对 ~/.gemini, 不能绝对路径
    return os.path.relpath(state_dir, Path.home() / ".gemini")

def run_tui(binary, out, port):
    out.mkdir(parents=True, exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), _Gemini)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(tempfile.mkdtemp(prefix="agy-tui-win-"))
    workspace = root / "work"; state_dir = root / "state"; workspace.mkdir(); state_dir.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGY_", "GEMINI_", "GOOGLE_"))}
    env.update(GEMINI_API_KEY="probe", GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{port}",
               AGY_CLI_DISABLE_AUTO_UPDATE="true", AGY_CLI_AUTO_COMPACT_OVERRIDE="512K",
               TERM="xterm-256color", COLORTERM="truecolor")
    # 忠实照抄原作者 rehearse 的 settings
    settings = {"modelProvider": "gemini", "model": "Gemini 4 Hydrogen (High)", "showTips": False}
    argv = [str(binary), f"--app_data_dir={_state_subdir(state_dir)}", "--settings", json.dumps(settings)]
    proc = PtyProcess.spawn(argv, cwd=str(workspace), env=env, dimensions=(ROWS, COLS))

    # 后台读线程: pywinpty read() 返回 str(非bytes), 阻塞直到有数据; 入队, 无 sleep 轮询
    q = queue.Queue(); raw = bytearray(); stop = threading.Event()
    def reader():
        while not stop.is_set():
            try: chunk = proc.read(65536)   # str
            except EOFError: q.put(None); return
            except Exception as e:
                # 停止信号引发的异常是正常的; 其它异常入队让主逻辑可见, 不静默掩盖
                if not stop.is_set():
                    q.put(f"<READ_ERROR:{type(e).__name__}:{e}>")
                return
            raw.extend(chunk.encode("utf-8", "replace")); q.put(chunk)
    threading.Thread(target=reader, daemon=True).start()

    screen = Screen()
    def drain(timeout):
        # 从 queue 取数据直到 timeout 无新数据; queue.get(timeout) 事件驱动
        while True:
            try: chunk = q.get(timeout=timeout)
            except queue.Empty: return
            if chunk is None: return
            if chunk.startswith("<READ_ERROR:"):
                raise RuntimeError(chunk)   # 读取错误可见, 不静默掩盖
            text = chunk   # pywinpty 已解码为 str
            if "\x1b]11;?" in text: proc.write("\x1b]11;rgb:0000/0000/0000\x1b\\")
            if "\x1b[c" in text or "\x1b[0c" in text: proc.write("\x1b[?62;22c")
            if "\x1b[6n" in text: proc.write(f"\x1b[{screen.row+1};{min(screen.col,COLS-1)+1}R")
            screen.feed(text)

    try:
        # 忠实照抄原作者 probe_agy.run_tui: 固定 ONBOARDING + SCENARIO, 不发明自适应
        drain(6)
        for name, keys, wait in ONBOARDING + SCENARIO:
            if keys: proc.write(keys)
            drain(wait)
            if name: (out / f"{name}.txt").write_text(screen.dump(), encoding="utf-8")
        (out / "final.txt").write_text(screen.dump(), encoding="utf-8")
    finally:
        stop.set()
        # 进程可能已自行退出, 此时 terminate 抛异常是正常的; 不掩盖其它异常
        try:
            proc.terminate(force=True)
        except (OSError, EOFError):
            pass
        server.shutdown(); server.server_close()
        (out / "raw.bin").write_bytes(raw)
        shutil.rmtree(root, ignore_errors=True)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

# 照抄原作者 probe_agy._MASKS: mask 临时目录/版本/秒数等噪音, diff 只剩真实站点差异
_MASKS = [(re.compile(r"agy-tui-win-\w+"), "agy-tui-X"),
          (re.compile(r"\b1\.\d+\.\d+\b"), "N.N.N"),
          (re.compile(r"\b\d+s\b"), "Ns"),
          (re.compile(r"[A-Za-z]:[\\/][^ '\"\r\n]*?/work"), "<WORK>"),
          (re.compile(r"[A-Za-z]:\\\\Users\\\\35317\\\\AppData\\\\Local\\\\Temp\\\\agy-tui-win-\w+"), "<WORK>")]

def mask(text: str) -> str:
    for pat, repl in _MASKS:
        text = pat.sub(repl, text)
    return text

def diff_snapshots(outdir: Path) -> int:
    """diff stock vs patched 的快照; 返回有差异的快照数。差异是补丁的真实行为效果。"""
    import difflib
    total = 0
    stock_dir, patched_dir = outdir / "stock", outdir / "patched"
    for f in sorted(stock_dir.glob("*.txt")):
        b = patched_dir / f.name
        if not b.exists():
            continue
        a_lines = mask(f.read_text(encoding="utf-8")).splitlines()
        b_lines = mask(b.read_text(encoding="utf-8")).splitlines()
        if a_lines == b_lines:
            continue
        total += 1
        print(f"\n===== {f.name} =====", flush=True)
        for line in difflib.unified_diff(a_lines, b_lines, "stock", "patched", lineterm="", n=1):
            print(line, flush=True)
    print(f"\n有差异的快照: {total} 个", flush=True)
    return total

def _visible_text(raw: bytes) -> str:
    """raw pty 字节 -> 去掉 ANSI 控制序列的纯文本, 供站点效果统计。"""
    t = re.sub(rb"\x1b\[[?>=<]?[0-9;:]*[ -/]*[@-~]", b"", raw)
    t = re.sub(rb"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", b"", t)
    return t.decode("utf-8", "replace")

def evidence(outdir: Path) -> int:
    """统计 stock vs patched 的可见站点效果(省略号/verb/横线等), 输出可证伪对照表。
    返回不一致的指标数(0=全部符合预期)。"""
    a = _visible_text((outdir / "stock" / "raw.bin").read_bytes())
    b = _visible_text((outdir / "patched" / "raw.bin").read_bytes())
    # (站点, 被统计的字符串, stock 应满足, patched 应满足)
    # pending line 耗时后缀形态: "<thought snippet>...<N>s" (stock) vs 无(shimmer 抑制)
    def has_phase_suffix(s):
        # 只认省略号(…)/三连点(...)紧跟的秒数: "fits.... 1s" 形态; 不匹配 "Thought for 5s"
        return re.search(r"(?:…|\.{3,})\s*\d+s", s) is not None
    # ��想 snippet 是否出现在 pending line(真实 thought 文本, 非 label)
    def has_snippet(s):
        return "so a short reply fits" in s or "inline code shows" in s
    checks = [
        ("#50a pending_ellipsis", "...", lambda s: s.count("...") > 0, lambda s: s.count("...") == 0),
        ("#50a pending_ellipsis", "…",   lambda s: s.count("…") == 0,   lambda s: s.count("…") > 0),
        ("#51f thinking_label",   "Thinking", lambda s: s.count("Thinking") == 0, lambda s: s.count("Thinking") > 0),
        ("#51f no_snippet",       "thought snippet", lambda s: has_snippet(s), lambda s: not has_snippet(s)),
        ("#50j no_phase_timer",   "phase suffix", lambda s: has_phase_suffix(s), lambda s: not has_phase_suffix(s)),
        ("#9 cot_header ▾→∴",     "'▾ Thought'", lambda s: "▾ Thought" in s, lambda s: "∴ Thought" in s and "▾ Thought" not in s),
    ]
    # #25 横线去除: 用最终快照判断(stock 的 '> hello' 行有 ───, patched 无), raw 流式态不可靠
    snap_a = (outdir / "stock" / "final.txt").read_text(encoding="utf-8")
    snap_b = (outdir / "patched" / "final.txt").read_text(encoding="utf-8")
    rule = re.compile(r">\s*hello─{3,}")
    checks.append(("#25 no_prompt_rule", "snapshot rule",
                   lambda _s: rule.search(snap_a) is not None,
                   lambda _s: rule.search(snap_b) is None))
    bad = 0
    print("\n===== 站点效果证据 =====")
    for site, label, want_a, want_b in checks:
        ra, rb = want_a(a), want_b(b)
        ok = ra and rb
        if not ok: bad += 1
        print(f"  {'OK ' if ok else 'FAIL'} {site:<24} {label:<14} stock={ra} patched={rb}")
    print(f"\n证据检查: {len(checks)-bad}/{len(checks)} 通过")
    return bad

if __name__ == "__main__":
    stock, patched, outdir = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    print(f"mode={'fast' if FAST else 'normal'}, mock={THINK_GAP}s gap", flush=True)
    print("stock TUI...", flush=True); run_tui(stock, outdir / "stock", free_port())
    print("patched TUI...", flush=True); run_tui(patched, outdir / "patched", free_port())
    print("done, diff:", flush=True); diff_snapshots(outdir)
    evidence(outdir)
