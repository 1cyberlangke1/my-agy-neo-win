#!/usr/bin/env python3
"""Probe an agy binary as it is used, on a loopback endpoint that spends no quota.

`rehearse` is the whole upgrade rehearsal in one command: it fetches a newer release (or takes
`--stock`), and on copies, never the installed binary, reports what upstream changed and whether
the patch still holds. It runs the three checks below, each against a loopback endpoint and an
isolated app data dir:

    wire    one print-mode turn per model ID; prints the request path and thinking config it sends
    tui     drives the TUI in a pty through a canned turn (two thoughts, an answer), `/model`, its
            context selector and `/context`; writes each screen as text plus its styled runs
    sites   compares every patch site of two clean binaries: patched bytes, and the stock code around
            them. A site whose bytes are derived from the binary always reads as clean, so this is
            what catches a struct field or frame slot that moved (references/context-window-patch.md §5.4)

`tui --against DIR` diffs the new snapshots against an earlier run, with versions, temp paths and
elapsed seconds masked. A pty cannot be opened inside the Claude Code sandbox; run `tui` outside it.

    python3 probe_agy.py rehearse
    python3 probe_agy.py wire  --binary /tmp/agy-new/agy
    python3 probe_agy.py tui   --binary ~/.local/bin/agy --out /tmp/tui-old
    python3 probe_agy.py tui   --binary /tmp/agy-new/agy --out /tmp/tui-new --against /tmp/tui-old
    python3 probe_agy.py sites ~/.local/bin/agy.v1.5.11.orig /tmp/agy-new/agy.v1.5.12.orig
"""

from __future__ import annotations

import argparse
import codecs
import difflib
import http.server
import json
import os
import queue
import re
import shutil
import struct
import concurrent.futures
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

_HERE = Path(__file__).resolve().parent
# 同 patch_agy_win.py: win/ 与仓库根都在 sys.path 上, 依赖上游 patch_agy/prompt_templates。
for _p in (_HERE, _HERE.parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from winpty import PtyProcess

import capture_prompt_win as capture_prompt
import patch_agy
import prompt_templates

DEFAULT_BINARY = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData/Local"))) / "agy/bin/agy.exe"
STATE_DIR = Path.home() / ".gemini" / capture_prompt.STATE_SUBDIR
WIRE_MODELS = [
    *(f"gemini-4-neon-{e}" for e in ("low", "medium", "high", "xhigh")),
    *(f"gemini-4-hydrogen-{e}" for e in ("low", "medium", "high", "xhigh")),
    *(f"gemini-4-carbon-{e}" for e in ("low", "medium", "high")),
    *(f"gemini-4-argon-{e}" for e in ("low", "medium", "high")),
]
COLS, ROWS = 110, 60  # tall enough that no probed screen scrolls its first rows away
THOUGHTS = (
    "**Weighing the greeting**\n\nThe user said hello, so a short reply fits.",
    "\n\nSecond paragraph: mention one command so inline code shows.",
)
ANSWER = "Hello. Run `ls` to list files.\n\nSecond paragraph of the answer."
# A fresh app data dir opens with the color scheme, the terms (opt out of data use), and folder trust.
ONBOARDING = [("", "\r", 1.5), ("", "\r", 0.8), ("", "\x1b[B", 0.6), ("", "\x1b[C", 0.6), ("", "\r", 2.5), ("start", "\r", 4.0)]
SCENARIO = [
    ("typed", "hello", 0.8),
    ("thinking", "\r", 3.8),      # the second thought is live; the pending line counts
    ("done", "", 6.0),
    ("model", "/model\r", 2.5),
    ("model-context", "\t", 1.0),  # tab moves the context selector
    ("model-closed", "\x1b", 1.0),
    ("context", "/context\r", 2.5),
]


# --- wire -------------------------------------------------------------------------------------

def _state_subdir(path: Path) -> str:
    """Compute `--app_data_dir` relative to `~/.gemini` (Go's filepath.Join strips leading `/`)."""
    return os.path.relpath(path, Path.home() / ".gemini")


def run_wire(binary: Path, models: list[str], max_workers: int = 6) -> dict[str, str]:
    """Print, and return by model ID, the request each one sends; a model the binary rejects maps to `FAILED: ...`."""
    root = Path(tempfile.mkdtemp(prefix="agy-wire-"))

    def probe_one(idx: int, model: str) -> tuple[str, str]:
        work = root / f"w{idx}"
        state = root / f"s{idx}"
        work.mkdir()
        try:
            path, body = capture_prompt.run_scenario_with_path(
                binary, work, ["--model", model], "say hi", state_subdir=_state_subdir(state),
            )
        except RuntimeError as exc:
            reason = next((line for line in str(exc).splitlines() if line.startswith("error:")), str(exc).splitlines()[-1])
            return model, f"FAILED: {reason[:160]}"
        config = body.get("generationConfig", {})
        return model, f"{path.split('?')[0]:56s} thinkingConfig={json.dumps(config.get('thinkingConfig'))}"

    sent: dict[str, str] = {}
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(models)))) as pool:
            futs = [pool.submit(probe_one, idx, m) for idx, m in enumerate(models)]
            for fut in futs:
                model, line = fut.result()
                sent[model] = line
                print(f"{model:26s} {line}", flush=True)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    return sent


# --- tui --------------------------------------------------------------------------------------

class _Gemini(http.server.BaseHTTPRequestHandler):
    """Answers the agent turn with a slow stream of two thoughts and an answer; anything else briefly."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *_: object) -> None:
        pass

    def _send(self, body: bytes, content_type: str) -> None:
        self.send_response(200)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._send(b'{"models":[]}', "application/json")

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("content-length", 0)))
        stream = "streamGenerateContent" in self.path
        if not stream or len(body) < 20000:  # titles and other background calls carry short prompts
            reply = json.dumps({
                "candidates": [{"content": {"role": "model", "parts": [{"text": "Greeting"}]}, "finishReason": "STOP"}],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 1, "totalTokenCount": 11},
            }).encode()
            if stream:
                self._send(b"data: " + reply + b"\n\n", "text/event-stream")
            else:
                self._send(reply, "application/json")
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("connection", "close")
        self.end_headers()

        def event(parts: list[dict], **candidate: object) -> None:
            data: dict = {"candidates": [{"content": {"role": "model", "parts": parts}, **candidate}]}
            if candidate:
                data["usageMetadata"] = {"promptTokenCount": 41000, "candidatesTokenCount": 30, "thoughtsTokenCount": 25, "totalTokenCount": 41055}
            self.wfile.write(b"data: " + json.dumps(data).encode() + b"\n\n")
            self.wfile.flush()

        for thought in THOUGHTS:
            event([{"text": thought, "thought": True}])
            time.sleep(2.5)
        event([{"text": ANSWER}])
        time.sleep(0.3)
        event([{"text": ""}], finishReason="STOP")
        self.close_connection = True


_CSI = re.compile(r"\x1b\[([?>=<]?)([0-9;:]*)[ -/]*([@-~])")
_STRING = re.compile(r"\x1b[\]P_^][^\x07\x1b]*(?:\x07|\x1b\\)")
_SGR_FLAGS = {1: "bold", 2: "faint", 3: "italic", 4: "underline", 7: "reverse"}
_SGR_RESETS = {22: ("bold", "faint"), 23: ("italic",), 24: ("underline",), 27: ("reverse",), 39: ("fg",), 49: ("bg",)}
_BLANK = (" ", "")


class Screen:
    """The subset of a VT100 that bubbletea's renderer uses: cursor moves, erases, scrolls, and SGR."""

    def __init__(self) -> None:
        self.grid = [[_BLANK] * COLS for _ in range(ROWS)]
        self.row = self.col = 0  # col == COLS is a pending wrap
        self.attrs: dict[str, object] = {}
        self.pending = ""

    def _style(self) -> str:
        return ",".join(k if v is True else f"{k}={v}" for k, v in sorted(self.attrs.items()))

    def _erased(self) -> tuple[str, str]:
        return (" ", self._style()) if "bg" in self.attrs else _BLANK

    def _line_feed(self) -> None:
        if self.row == ROWS - 1:
            self.grid.pop(0)
            self.grid.append([_BLANK] * COLS)
        else:
            self.row += 1

    def _sgr(self, params: list[int]) -> None:
        i = 0
        while i < len(params):
            p = params[i]
            if p == 0:
                self.attrs = {}
            elif p in _SGR_FLAGS:
                self.attrs[_SGR_FLAGS[p]] = True
            elif p in _SGR_RESETS:
                for key in _SGR_RESETS[p]:
                    self.attrs.pop(key, None)
            elif p in (38, 48) and i + 2 < len(params):
                key = "fg" if p == 38 else "bg"
                if params[i + 1] == 5:
                    self.attrs[key] = str(params[i + 2])
                    i += 2
                else:
                    self.attrs[key] = "#%02x%02x%02x" % tuple(params[i + 2 : i + 5])
                    i += 4
            elif 30 <= p <= 37 or 90 <= p <= 97:
                self.attrs["fg"] = str(p - 30 if p < 90 else p - 82)
            elif 40 <= p <= 47 or 100 <= p <= 107:
                self.attrs["bg"] = str(p - 40 if p < 100 else p - 92)
            i += 1

    def _csi(self, params: list[str], final: str) -> None:
        def n(k: int = 0, default: int = 1) -> int:
            return int(params[k]) if len(params) > k and params[k] else default

        if final == "m":
            self._sgr([int(p) if p else 0 for p in params] or [0])
            return
        self.col = min(self.col, COLS - 1)  # any cursor command drops a pending wrap
        if final in "Hf":
            self.row, self.col = min(ROWS, n(0)) - 1, min(COLS, n(1)) - 1
        elif final == "A":
            self.row = max(0, self.row - n())
        elif final == "B":
            self.row = min(ROWS - 1, self.row + n())
        elif final == "C":
            self.col = min(COLS - 1, self.col + n())
        elif final == "D":
            self.col = max(0, self.col - n())
        elif final == "G":
            self.col = min(COLS, n()) - 1
        elif final == "d":
            self.row = min(ROWS, n()) - 1
        elif final == "K":
            mode = n(0, 0)
            span = (self.col, COLS) if mode == 0 else (0, self.col + 1) if mode == 1 else (0, COLS)
            self.grid[self.row][span[0] : span[1]] = [self._erased()] * (span[1] - span[0])
        elif final == "X":
            end = min(COLS, self.col + n())
            self.grid[self.row][self.col : end] = [self._erased()] * (end - self.col)
        elif final == "J":
            mode = n(0, 0)
            if mode == 0:
                self.grid[self.row][self.col :] = [_BLANK] * (COLS - self.col)
                for r in range(self.row + 1, ROWS):
                    self.grid[r] = [_BLANK] * COLS
            elif mode in (2, 3):
                self.grid = [[_BLANK] * COLS for _ in range(ROWS)]
        elif final == "L":
            for _ in range(n()):
                self.grid.insert(self.row, [_BLANK] * COLS)
                self.grid.pop()
        elif final == "M":
            for _ in range(n()):
                self.grid.pop(self.row)
                self.grid.append([_BLANK] * COLS)
        elif final == "S":
            for _ in range(n()):
                self.grid.pop(0)
                self.grid.append([_BLANK] * COLS)

    def feed(self, text: str) -> None:
        text, i = self.pending + text, 0
        while i < len(text):
            ch = text[i]
            if ch == "\x1b":
                if m := _CSI.match(text, i):
                    if not m.group(1):  # private modes and queries change nothing on screen
                        self._csi(m.group(2).replace(":", ";").split(";") if m.group(2) else [], m.group(3))
                    i = m.end()
                elif m := _STRING.match(text, i):
                    i = m.end()
                elif i + 1 < len(text) and text[i + 1] not in "[]P_^":
                    i += 3 if text[i + 1] in "()" else 2
                else:
                    break  # an unfinished sequence: wait for the rest
                continue
            if ch == "\r":
                self.col = 0
            elif ch == "\n":
                self._line_feed()
            elif ch == "\b":
                self.col = max(0, min(self.col, COLS - 1) - 1)
            elif ch == "\t":  # the renderer moves the cursor with hard tabs
                self.col = min(COLS - 1, (min(self.col, COLS - 1) // 8 + 1) * 8)
            elif ch >= " ":
                if self.col >= COLS:
                    self.col = 0
                    self._line_feed()
                self.grid[self.row][self.col] = (ch, self._style())
                self.col += 1
            i += 1
        self.pending = text[i:]

    def dump(self) -> str:
        """Each non-empty row as text, followed by its styled runs (`~ [style]'text'`) when it has any."""
        out: list[str] = []
        for cells in self.grid:
            text = "".join(c for c, _ in cells).rstrip()
            if not text and not any(style for _, style in cells):
                continue
            out.append(text)
            runs, start = [], 0
            for end in range(1, COLS + 1):
                if end == COLS or cells[end][1] != cells[start][1]:
                    if cells[start][1]:
                        runs.append(f"[{cells[start][1]}]{''.join(c for c, _ in cells[start:end])!r}")
                    start = end
            if runs:
                out.append("      ~ " + " ".join(runs))
        return "\n".join(out) + "\n"


def _spawn_pty(argv: list[str], cwd: Path, env: dict) -> tuple:
    """pywinpty 启动 TUI + 后台读线程入队(替代 Unix os.openpty/select)。返回 (proc, q, raw, stop)。"""
    proc = PtyProcess.spawn(argv, cwd=str(cwd), env=env, dimensions=(ROWS, COLS))
    q: queue.Queue = queue.Queue()
    raw = bytearray()
    stop = threading.Event()

    def reader() -> None:
        while not stop.is_set():
            try:
                chunk = proc.read(65536)          # pywinpty 返回 str, 阻塞至有数据
            except EOFError:
                q.put(None); return
            except Exception as e:                # 停止后的异常正常; 其它入队可见
                if not stop.is_set():
                    q.put(f"<READ_ERROR:{type(e).__name__}:{e}>")
                return
            raw.extend(chunk.encode("utf-8", "replace"))
            q.put(chunk)

    threading.Thread(target=reader, daemon=True).start()
    return proc, q, raw, stop


def _write_or_close(proc, text: str) -> bool:
    """向 pty 写数据, 把"子进程已退出"转成返回值。
    input=pty 句柄/待写文本; output=True=写入成功, False=pty 已关闭。
    预期=上游 POSIX 下同义情况表现为 pump 提前 return 而非崩溃; winpty 抛 EOFError/OSError,
          这里统一吞成 False 让调用方等效中止交互, 由后续检查报告失败。
    """
    try:
        proc.write(text)
        return True
    except (EOFError, OSError):
        return False


def run_tui(binary: Path, out: Path, settings: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Gemini)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(tempfile.mkdtemp(prefix="agy-tui-"))
    workspace = root / "work"
    state_dir = root / "state"
    workspace.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGY_", "GEMINI_", "GOOGLE_"))}
    env.update(
        GEMINI_API_KEY="probe", GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{server.server_port}",
        AGY_CLI_DISABLE_AUTO_UPDATE="true", AGY_CLI_AUTO_COMPACT_OVERRIDE="512K",
        TERM="xterm-256color", COLORTERM="truecolor",
    )
    argv = [str(binary), f"--app_data_dir={_state_subdir(state_dir)}", "--settings", json.dumps(settings)]
    proc, q, raw, stop = _spawn_pty(argv, workspace, env)
    screen = Screen()

    def pump(seconds: float) -> None:
        deadline = time.time() + seconds
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                return
            try:
                chunk = q.get(timeout=remain)          # str; 事件驱动, 无轮询
            except queue.Empty:
                return
            if chunk is None:
                return
            if chunk.startswith("<READ_ERROR:"):
                raise RuntimeError(chunk)
            # Answer what bubbletea asks at startup: background color (dark), device attributes, cursor.
            if "\x1b]11;?" in chunk:
                if not _write_or_close(proc, "\x1b]11;rgb:0000/0000/0000\x1b\\"):
                    return
            if "\x1b[c" in chunk or "\x1b[0c" in chunk:
                if not _write_or_close(proc, "\x1b[?62;22c"):
                    return
            if "\x1b[6n" in chunk:
                if not _write_or_close(proc, f"\x1b[{screen.row + 1};{min(screen.col, COLS - 1) + 1}R"):
                    return
            screen.feed(chunk)

    try:
        pump(6)
        for name, keys, wait in ONBOARDING + SCENARIO:
            if not _write_or_close(proc, keys):
                break
            pump(wait)
            if name:
                (out / f"{name}.txt").write_text(screen.dump())
    finally:
        stop.set()
        try:
            proc.terminate(force=True)
        except (OSError, EOFError):
            pass
        server.shutdown()
        server.server_close()
        (out / "raw.bin").write_bytes(raw)
        shutil.rmtree(root, ignore_errors=True)


_MASKS = [(re.compile(r"agy-tui-\w+"), "agy-tui-X"), (re.compile(r"\b1\.\d+\.\d+\b"), "N.N.N"), (re.compile(r"\b\d+s\b"), "Ns")]


def diff_snapshots(old: Path, new: Path) -> int:
    """Diff two snapshot dirs; return how many screens differ.

    `thinking` is a moving frame, so it is compared as text with the spinner masked: the running
    light's position and the spinner's phase depend on when the frame was taken.
    """
    def lines(path: Path) -> list[str]:
        text = path.read_text()
        for pattern, mask in _MASKS:
            text = pattern.sub(mask, text)
        if path.stem == "thinking":
            return [re.sub("[◐◓◑◒]", "◐", line) for line in text.splitlines() if not line.startswith("      ~ ")]
        return text.splitlines()

    changed = 0
    for name in [name for name, _, _ in ONBOARDING + SCENARIO if name]:
        a, b = old / f"{name}.txt", new / f"{name}.txt"
        delta = list(difflib.unified_diff(lines(a), lines(b), str(a), str(b), lineterm="", n=0))
        print(f"{name:14s} {'identical' if not delta else f'{len(delta) - 2} diff lines'}")
        if delta:
            changed += 1
            print("\n".join("    " + line[:220] for line in delta[2:42]))
    return changed


# --- sites ------------------------------------------------------------------------------------

def _pc_relative(word: int) -> bool:
    return (
        (word & 0x7C000000) == 0x14000000                        # b, bl
        or (word & 0x9F000000) in (0x90000000, 0x10000000)       # adrp, adr
        or (word & 0xFF000010) == 0x54000000                     # b.cond
        or (word & 0x7E000000) in (0x34000000, 0x36000000)       # cbz/cbnz, tbz/tbnz
    )


def _word_diff(a: bytes, b: bytes) -> list[str]:
    """Words that differ and are not addresses: branches, and the `add`/`ldr` that completes an `adrp`."""
    count = min(len(a), len(b)) // 4
    out, prev = [], 0
    for i, (x, y) in enumerate(zip(struct.unpack(f"<{count}I", a[: count * 4]), struct.unpack(f"<{count}I", b[: count * 4]))):
        completes_adrp = (prev & 0x9F000000) == 0x90000000 and (prev & 31) == ((x >> 5) & 31)
        if x != y and not _pc_relative(x) and not completes_adrp:
            out.append(f"+{i * 4:#x} {x:08x}->{y:08x}")
        prev = x
    return out


def compare_sites(old_bin: Path, new_bin: Path, context: int = 0x40) -> int:
    old, new = old_bin.read_bytes(), new_bin.read_bytes()
    resolve = lambda path, data: {s.name: s for s in patch_agy.resolve_patch_sites(data, patch_agy.detect_binary_version(path), strict=True)}
    old_sites, new_sites = resolve(old_bin, old), resolve(new_bin, new)
    for label, here, there in (("only in old", old_sites, new_sites), ("only in new", new_sites, old_sites)):
        gone: dict[str, int] = {}
        for name in here.keys() - there.keys():
            gone[here[name].domain] = gone.get(here[name].domain, 0) + 1
        for domain, count in sorted(gone.items()):
            print(f"{label}: {count} {domain} site(s)")
    flagged = 0
    for name, b in new_sites.items():
        a = old_sites.get(name)
        if a is None or a.domain == "prompt":  # text, not code
            continue
        notes = []
        if len(a.patched) != len(b.patched):
            notes.append(f"patched length {len(a.patched)} -> {len(b.patched)}")
        elif delta := _word_diff(a.patched, b.patched):
            notes.append("patched: " + " ".join(delta))
        around = lambda data, s: data[s.offset - context : s.offset + len(s.patched) + context]
        if delta := _word_diff(around(old, a), around(new, b)):
            notes.append(f"stock code around it ({len(delta)} words): " + " ".join(delta[:8]))
        if notes:
            flagged += 1
            print(f"- {name}\n    " + "\n    ".join(notes))
    print(f"{len(new_sites)} sites, {flagged} to read: every flagged word should be a frame slot or a field that moved, never a different instruction")
    return flagged


# --- rehearse ---------------------------------------------------------------------------------

def _stage(clean: Path, dest: Path) -> tuple[Path, Path, str]:
    """Copy a clean binary to `dest/agy` and link it as the backup --apply patches from; return both and the version."""
    dest.mkdir(parents=True, exist_ok=True)
    binary = dest / "agy"
    binary.unlink(missing_ok=True)  # on a second rehearsal `clean` may be this directory's own backup, a link to it
    shutil.copy2(clean, binary)
    binary.chmod(0o755)
    version = patch_agy.detect_binary_version(binary)
    backup = patch_agy.backup_path_for(binary)
    backup.unlink(missing_ok=True)
    os.link(binary, backup)  # --apply replaces `agy` with a new file, so the link stays clean
    return binary, backup, version


def _scaffold_templates(stock: Path, version: str, old_version: str) -> tuple[str, str]:
    """Make `templates/v<version>/` when the release has none: carry the previous release's changes over
    when Google's originals under them are unchanged, by digest. The originals go to `stock/`, which git
    ignores, for a person to read."""
    templates = prompt_templates.TEMPLATES_ROOT
    new_dir, old_dir = templates / f"v{version}", templates / f"v{old_version}"
    if (new_dir / "system_prompts").is_dir():
        return "ok", "present"
    slots = {s.name: s for s in prompt_templates.iter_templates(stock.read_bytes())}
    for slot in slots.values():
        (new_dir / "stock" / slot.name).parent.mkdir(parents=True, exist_ok=True)
        (new_dir / "stock" / slot.name).write_bytes(slot.content)
    manifest = json.loads((old_dir / "prompt_overrides.json").read_text())
    moved = [name for name, entry in manifest["templates"].items()
             if (slot := slots.get(f"system_prompts/{name}")) is None
             or prompt_templates.stock_digest(slot.content) != entry["stock_sha256"]]
    if moved:
        return "FAIL", (f"Google changed templates we change: {', '.join(moved)}. Originals dumped to {new_dir}/stock; "
                        f"review each, then write templates/v{version}/ (templates/v{old_version}/README.md, Editing)")
    shutil.copytree(old_dir / "system_prompts", new_dir / "system_prompts")
    manifest["$comment"] = manifest["$comment"].replace(f"agy v{old_version}", f"agy v{version}")
    (new_dir / "prompt_overrides.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    return "ok", f"scaffolded from v{old_version} ({len(manifest['templates'])} changed templates, originals unchanged); README.md is left to write"


def _stock_prompt(backup: Path, version: str, old_backup: Path, old_version: str) -> tuple[str, str]:
    """Capture the stock prompt and tools; an experiment's default can change what the same templates render.
    The captures stay local (git ignores stock/); the previous release's is taken first when it is missing."""
    new, old = (prompt_templates.TEMPLATES_ROOT / f"v{v}" / "stock" for v in (version, old_version))
    for binary, dest in ((old_backup, old), (backup, new)):
        if binary is backup or not (dest / "PROMPT.md").is_file():
            run = subprocess.run([sys.executable, str(capture_prompt.REPO / "capture_prompt.py"), "--binary", str(binary)],
                                 capture_output=True, text=True)
            if run.returncode:
                return "FAIL", f"capture_prompt.py: {run.stderr.strip().splitlines()[-1] if run.stderr.strip() else run.returncode}"
    same_prompt = (new / "PROMPT.md").read_text().split("\n", 1)[1] == (old / "PROMPT.md").read_text().split("\n", 1)[1]
    same_tools = (new / "tools.json").read_bytes() == (old / "tools.json").read_bytes()
    if same_prompt and same_tools:
        return "ok", f"rendered prompt and tool schemas identical to v{old_version}"
    what = " and ".join(n for n, same in (("PROMPT.md", same_prompt), ("tools.json", same_tools)) if not same)
    return "READ", f"{what} differ from v{old_version}: diff templates/v{old_version}/stock templates/v{version}/stock"


def run_live_probe(binary: Path, ka_wait: bool = False) -> tuple[bool, str]:
    """Single-session gateway PTY probe verifying SessionId, native keepalive telemetry, DEC 2031, and `/thinking` orthogonality.
    ka_wait=True: 空闲 290s 让 keepalive ping 真实发出并断言其到达网关(升级闭环语义层第五步, 全程约 7 分钟)。"""
    reqs: list[tuple[str, dict]] = []
    turn_idx = [0]

    class _LiveHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: object) -> None:
            pass

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))))
            reqs.append((self.path, body))
            is_main = "streamGenerateContent" in self.path and len(json.dumps(body)) >= 12000
            if not is_main:
                reply = json.dumps({
                    "candidates": [{"content": {"role": "model", "parts": [{"text": "Title"}]}, "finishReason": "STOP"}],
                    "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 1, "totalTokenCount": 11},
                }).encode()
                payload = b"data: " + reply + b"\n\n" if "streamGenerateContent" in self.path else reply
                ct = "text/event-stream" if "streamGenerateContent" in self.path else "application/json"
                self.send_response(200)
                self.send_header("content-type", ct)
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return

            turn_idx[0] += 1
            t = turn_idx[0]
            thought = (
                "**Checking probe**\n\nHidden while folded."
                if t == 1
                else "**Checking expanded**\n\nExpanded body text."
            )
            answer = (
                "First answer."
                if t == 1
                else "Second answer.\n\n```text\nlight_code_probe\n```\n\n```python\ndef probe(): return 1\n```"
            )
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("connection", "close")
            self.end_headers()
            chunks = [
                {"candidates": [{"content": {"role": "model", "parts": [{"thought": True, "text": thought}]}}],
                 "usageMetadata": {"promptTokenCount": 1200, "candidatesTokenCount": 10, "cachedContentTokenCount": 1000, "totalTokenCount": 1210}},
                {"candidates": [{"content": {"role": "model", "parts": [{"text": answer}]}, "finishReason": "STOP"}],
                 "usageMetadata": {"promptTokenCount": 1200, "candidatesTokenCount": 15, "thoughtsTokenCount": 25, "cachedContentTokenCount": 1000, "totalTokenCount": 1240}},
            ]
            for i, c in enumerate(chunks):
                self.wfile.write(b"data: " + json.dumps(c).encode() + b"\n\n")
                self.wfile.flush()
                if i == 0:
                    time.sleep(1.2)
            self.close_connection = True

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LiveHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(tempfile.mkdtemp(prefix="agy-live-"))
    work, state = root / "work", root / "state"
    work.mkdir()
    sl_log = root / "sl.jsonl"
    # Windows: agy 用 cmd /c 执行 statusLine.command; 用 .cmd 调系统 python (读 stdin JSON 追加到日志, 回 SL_OK)
    sl_py = root / "sl_probe.py"
    sl_py.write_text(
        "import sys\n"
        f"open({str(sl_log)!r}, 'ab').write(sys.stdin.buffer.read().strip() + b'\\n')\n"
        "print('SL_OK')\n",
        encoding="utf-8",
    )
    sl_script = root / "sl.cmd"
    sl_script.write_text(f'@echo off\r\n"{sys.executable}" "{sl_py}"\r\n', encoding="utf-8")

    settings = {
        "modelProvider": "",
        "model": "gemini-4-hydrogen-high",
        "verbosity": "high",
        "showThinking": False,
        "showTips": False,
        "statusLine": {"type": "command", "command": str(sl_script), "enabled": True},
    }
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGY_", "GEMINI_", "GOOGLE_"))}
    env.update(
        TERM="xterm-256color",
        COLORTERM="truecolor",
        AGY_CLI_DISABLE_AUTO_UPDATE="true",
        AGY_CLI_AUTO_COMPACT_OVERRIDE="512K",
        AGY_LLM_GATEWAY_URL=f"http://127.0.0.1:{server.server_port}",
        AGY_LLM_GATEWAY_API_KEY="probe",
        AGY_LLM_GATEWAY_WIRE_PROTOCOL="genai",
        AGY_LLM_GATEWAY_MODELS="gemini-4-hydrogen-high",
        AGY_CACHE_MAX_TOUCHES="12",
    )
    argv = [str(binary), f"--app_data_dir={_state_subdir(state)}", "--settings", json.dumps(settings)]
    proc, q, raw, stop = _spawn_pty(argv, work, env)
    screen = Screen()
    bg_reply = ["\x1b]11;rgb:0000/0000/0000\x1b\\"]
    osc_count = [0]

    def pump(seconds: float) -> None:
        deadline = time.time() + seconds
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                return
            try:
                chunk = q.get(timeout=remain)          # str; 事件驱动, 无轮询
            except queue.Empty:
                return
            if chunk is None:
                return
            if chunk.startswith("<READ_ERROR:"):
                raise RuntimeError(chunk)
            if "\x1b]11;?" in chunk:
                osc_count[0] += 1
                if not _write_or_close(proc, bg_reply[0]):
                    return
            if "\x1b[c" in chunk or "\x1b[0c" in chunk:
                if not _write_or_close(proc, "\x1b[?62;22c"):
                    return
            if "\x1b[6n" in chunk:
                if not _write_or_close(proc, f"\x1b[{screen.row + 1};{min(screen.col, COLS - 1) + 1}R"):
                    return
            screen.feed(chunk)

    turn1_dump = turn2_dump = light_dump = context_dump = ""
    osc_before = osc_after = 0
    pty_closed = False
    try:
        pump(4.0)
        for _ in range(4):
            dump = screen.dump()
            if any(k in dump for k in ("Do you trust", "Done", "Continue", "Next", "Accept", "Theme")):
                if not _write_or_close(proc, "\r"):
                    raise EOFError("pty closed during onboarding")
                pump(1.0)
            else:
                break
        # Turn 1: verbosity=high + /thinking off -> folded 1-line summary (no body, no token count)
        if not _write_or_close(proc, "first\r"):
            raise EOFError("pty closed before turn 1")
        pump(5.0)  # Windows 上 TUI/渲染比 macOS 慢, 留足流式+收尾时间
        turn1_dump = screen.dump()
        if ka_wait:
            # 实验注入: 空闲 290s (>270s keepalive ping 定时器), 事件驱动 pump 保持 TUI 存活
            pump(290)

        # Switch to /thinking on and run Turn 2 -> expanded body + closing header with 25 tokens
        if not _write_or_close(proc, "/thinking on\r"):
            raise EOFError("pty closed before /thinking on")
        pump(1.0)
        if not _write_or_close(proc, "second\r"):
            raise EOFError("pty closed before turn 2")
        # 等到 turn 2 真正完成: 长空闲后 TUI/网关冷启动可达数十秒, 固定 5s 会截在 Generating/Triangulating
        # 中途(stock 复现 => 截屏时机问题, 非补丁回归); "Second answer" 上屏 = 响应流式完成, 90s 兜底
        t2_deadline = time.time() + (90.0 if ka_wait else 5.0)
        while True:
            pump(2.0 if ka_wait else t2_deadline - time.time())
            if ka_wait and "Second answer" in screen.dump():
                break
            if not ka_wait or time.time() >= t2_deadline:
                break
        turn2_dump = screen.dump()

        # DEC Mode 2031 live dark -> light switch
        osc_before = osc_count[0]
        bg_reply[0] = "\x1b]11;rgb:ffff/ffff/ffff\x1b\\"
        if not _write_or_close(proc, "\x1b[?997;2n"):
            raise EOFError("pty closed before DEC 2031 switch")
        pump(2.5)
        light_dump = screen.dump()
        osc_after = osc_count[0]

        # /context shows native Auto-compact override from AGY_CLI_AUTO_COMPACT_OVERRIDE=512K
        if not _write_or_close(proc, "/context\r"):
            raise EOFError("pty closed before /context")
        pump(2.0)
        context_dump = screen.dump()
    except (EOFError, OSError):
        # 等价上游"pump 提前 return": 交互中止, 不伪造屏幕, 交由下面的检查如实报告。
        pty_closed = True
        osc_after = osc_count[0]
        dump = screen.dump()
        turn1_dump = turn2_dump = light_dump = context_dump = dump
    finally:
        stop.set()
        try:
            proc.terminate(force=True)
        except (OSError, EOFError):
            pass
        server.shutdown()
        server.server_close()
        raw_text = raw.decode("utf-8", errors="replace")
        sl_lines = [json.loads(l) for l in sl_log.read_text().splitlines() if l.strip()] if sl_log.exists() else []
        # 调试开关: AGY_PROBE_DUMP=<dir> 时把各阶段屏幕落盘(默认关闭, 不影响判定)。
        if os.environ.get("AGY_PROBE_DUMP"):
            dump_dir = Path(os.environ["AGY_PROBE_DUMP"])
            dump_dir.mkdir(parents=True, exist_ok=True)
            for dump_name, dump_text in (
                ("turn1", turn1_dump), ("turn2", turn2_dump),
                ("light", light_dump), ("context", context_dump), ("raw", raw_text),
            ):
                (dump_dir / f"{dump_name}.txt").write_text(dump_text, encoding="utf-8")
            # 网关请求取证: 每行 {path, body}; ka_wait 时可人工核对 keepalive ping 的 request_id/字段
            with (dump_dir / "requests.jsonl").open("w", encoding="utf-8") as fh:
                for p, b in reqs:
                    fh.write(json.dumps({"path": p, "body": b}, ensure_ascii=False) + "\n")
        shutil.rmtree(root, ignore_errors=True)

    failures: list[str] = []
    if pty_closed:
        failures.append("TUI process exited before the scripted turns completed (pty closed)")
    main_reqs = [b for p, b in reqs if "streamGenerateContent" in p and len(json.dumps(b)) >= 12000]
    if not main_reqs or not all(b.get("sessionId") for b in main_reqs):
        failures.append(f"SessionId missing on gateway request(s) ({len(main_reqs)} reqs)")
    if ka_wait:
        # keepalive ping e2e: 主 turn 后空闲 290s, 网关必须收到 maxOutputTokens=1 的缓存保温重放请求
        # (输出/预期: labels.request_id 以 "-keepalive-<n>" 结尾 + prompt_cache_keep_alive=true + 与主 turn 同 sessionId)
        pings = [b for p, b in reqs
                 if (b.get("generationConfig") or {}).get("maxOutputTokens") == 1
                 and (b.get("labels") or {}).get("prompt_cache_keep_alive") == "true"
                 and "-keepalive-" in str((b.get("labels") or {}).get("request_id") or "")]
        if not pings:
            failures.append(f"keepalive ping never reached the gateway ({len(reqs)} reqs captured)")
        elif main_reqs and pings[0].get("sessionId") != main_reqs[0].get("sessionId"):
            failures.append("keepalive ping sessionId differs from main turn (cache affinity broken)")
    ka_vals = [j["cache_keepalive"] for j in sl_lines if j.get("cache_keepalive")]
    if not ka_vals:
        failures.append("StatusLineData.cache_keepalive missing")
    else:
        v = ka_vals[-1]
        ts, touches, left, st = v & 0x3FFFFFFFF, (v >> 34) & 0xFF, (v >> 42) & 0xFF, (v >> 50) & 0x3
        # refreshedAt 应落在当前时间附近(±1h); 曾因写者多加单调 ext 致 ts=未来 194 年(7.9e9)仍过 1.7e9 下限
        now_epoch = int(time.time())
        if not (st == 1 and left == 12 and touches == 0 and now_epoch - 3600 < ts <= now_epoch + 3600):
            failures.append(f"unexpected cache_keepalive=(state={st}, left={left}, touches={touches}, ts={ts}, now={now_epoch})")
    if not any(j.get("context_window", {}).get("context_window_size", 0) >= 1_000_000 for j in sl_lines):
        failures.append("StatusLineData context_window_size < 1M")
    # 换行容错: TUI 行折行会把 "AGY_CLI_AUTO_COMPACT_OVERRIDE=512K" 拆到两行, 逐字匹配会假警报
    # (两侧都折叠空白后再比; needle 也折叠, 故 "Auto-compact at 512" 写成无空格形态)
    _ctx_flat = "".join(context_dump.split())
    if "Auto-compactat512" not in _ctx_flat or "AGY_CLI_AUTO_COMPACT_OVERRIDE=512K" not in _ctx_flat:
        failures.append("/context missing native Auto-compact 512K override row")
    if "\x1b[?2031h" not in raw_text or osc_after <= osc_before or "bg=237" not in turn1_dump or "bg=254" not in light_dump:
        _h = "\x1b[?2031h" in raw_text
        _d = "bg=237" in turn1_dump
        _l = "bg=254" in light_dump
        failures.append(f"DEC 2031 switch failed (2031h={_h}, osc={osc_before}->{osc_after}, dark237={_d}, light254={_l})")
    if "∴ Thought for" not in turn1_dump or "Checking probe" not in turn1_dump or "Hidden while folded." in turn1_dump or "25 tokens" in turn1_dump:
        failures.append("high + /thinking off did not fold to 1-line title without token count")
    if "Expanded body text." not in turn2_dump or "25 tokens" not in turn2_dump:
        failures.append("high + /thinking on did not expand thought body with token count")
    dark_plain_ok = ("#d0d0d0]'light_code_probe'" in turn2_dump or "fg=252]'light_code_probe'" in turn2_dump)
    light_plain_fixed = (
        "light_code_probe" in light_dump
        and "#d0d0d0]'light_code_probe'" not in light_dump
        and "fg=252]'light_code_probe'" not in light_dump
    )
    light_py_ok = ("#cf222e]'def'" in light_dump or "fg=160]'def'" in light_dump)
    if not (dark_plain_ok and light_plain_fixed and light_py_ok):
        failures.append(
            f"adaptive light code theme failed (dark_native={dark_plain_ok}, light_plain={light_plain_fixed}, light_py={light_py_ok})"
        )

    if failures:
        return False, "; ".join(failures)
    detail = "SessionId, keepalive(state=1,left=12), 512K auto-compact, DEC 2031 (237->254 + light code), /thinking off|on orthogonal"
    if ka_wait:
        _ping = next(b for b in main_reqs if (b.get("generationConfig") or {}).get("maxOutputTokens") == 1
                     and "-keepalive-" in str((b.get("labels") or {}).get("request_id") or ""))
        detail += f", keepalive ping e2e (request_id={(_ping.get('labels') or {}).get('request_id')}, maxOutputTokens=1)"
    return True, detail


_BG_CAP = 256 * 1024     # 上游 handlers.runTaskListeners.func7 的截断上限
# 每 40ms 吐 10 行 x 520B => 远超 256KiB, 且能持续到 4s 节流的多次刷新
_BG_CMD = ('$i=0; while ($i -lt 4000) { ("{0:D6} " -f $i) + ("y" * 500); $i++; '
           'if (($i % 10) -eq 0) { Start-Sleep -Milliseconds 40 } }')


def run_task_log_probe(binary: Path) -> tuple[bool, str]:
    """后台任务日志端到端(上游 `6ecc8f3` task-log-io): 断言 4s 节流 + 256KiB 尾巴。

    input=agy.exe 路径; output=(是否通过, 说明字符串);
    预期=用 `--print` 模式让 mock 网关吐 `run_command` 的 functionCall, 真跑一条长命令:
          logs/.../tasks/task-N.log 的刷新间隔应 ~4s, 大小应被截在 256KiB。
    为什么不用现有 PTY 流: 这条语义只在后台任务路径触发, 需要真实的工具执行。
    """
    body_seen: list[dict] = []
    state = {"main": 0, "reply": ""}

    class _BgHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: object) -> None:
            pass

        def _send(self, body: bytes, ct: str) -> None:
            self.send_response(200)
            self.send_header("content-type", ct)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._send(b'{"models":[]}', "application/json")

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("content-length", 0)))
            stream = "streamGenerateContent" in self.path
            if not stream or len(raw) < 3000:
                payload = json.dumps({"candidates": [{"content": {"role": "model",
                                                                  "parts": [{"text": "Title"}]},
                                                      "finishReason": "STOP"}]}).encode()
                self._send(b"data: " + payload + b"\n\n", "text/event-stream") if stream else self._send(payload, "application/json")
                return
            body_seen.append(raw)
            state["main"] += 1
            if state["main"] == 1:
                parts = [{"functionCall": {"name": "run_command", "args": {
                    "CommandLine": _BG_CMD,
                    "toolSummary": "Background log probe",
                    "WaitMsBeforeAsync": 500,
                    "NotificationTimeoutSeconds": 600,
                }}}]
            else:
                parts = [{"text": "done"}]
                state["reply"] = raw.decode("utf-8", "replace")
            payload = {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP"}],
                       "usageMetadata": {"promptTokenCount": 1200, "candidatesTokenCount": 5,
                                         "totalTokenCount": 1205}}
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(b"data: " + json.dumps(payload).encode() + b"\n\n")
            self.wfile.flush()
            self.close_connection = True

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BgHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(tempfile.mkdtemp(prefix="agy-tasklog-"))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGY_", "GEMINI_", "GOOGLE_"))}
    env.update(
        AGY_LLM_GATEWAY_URL=f"http://127.0.0.1:{server.server_port}",
        AGY_LLM_GATEWAY_API_KEY="probe",
        AGY_LLM_GATEWAY_WIRE_PROTOCOL="genai",
        AGY_LLM_GATEWAY_MODELS="gemini-4-hydrogen-high",
    )
    settings = {"modelProvider": "", "model": "gemini-4-hydrogen-high", "verbosity": "high",
                "showThinking": False, "showTips": False}
    started = time.time()
    proc = subprocess.Popen(
        [str(binary), "--app_data_dir=state", "--settings", json.dumps(settings),
         "--dangerously-skip-permissions", "--print-timeout", "80s", "--print", "run the probe command"],
        cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    hist: list[tuple[float, int, int]] = []
    log_path: Path | None = None
    conv_dir: Path | None = None
    try:
        while time.time() - started < 80:
            if log_path is None and state["reply"]:
                # 工具结果里直接给出日志路径 = 最权威的定位方式
                m = re.search(r"state/brain/([0-9a-f\-]{36})/.*?tasks/(task-\d+\.log)", state["reply"])
                if m:
                    conv_dir = Path(os.environ["USERPROFILE"]) / ".gemini" / "state" / "brain" / m.group(1)
                    cand = conv_dir / ".system_generated" / "tasks" / m.group(2)
                    if cand.exists():
                        log_path = cand
            if log_path is not None:
                try:
                    st = log_path.stat()
                except OSError:
                    st = None
                if st is not None and (not hist or (hist[-1][1], hist[-1][2]) != (st.st_size, st.st_mtime_ns)):
                    hist.append((round(time.time() - started, 2), st.st_size, st.st_mtime_ns))
                # 已有 >=3 次刷新且静默 6s => 任务结束, 提前收工
                if len(hist) >= 3 and time.time() - started > hist[-1][0] + 6:
                    break
            time.sleep(0.12)
    finally:
        server.shutdown()
        if proc.poll() is None:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        if conv_dir is not None and conv_dir.exists():
            shutil.rmtree(conv_dir, ignore_errors=True)   # 探针会话不留档
        shutil.rmtree(root, ignore_errors=True)

    if log_path is None or len(hist) < 3:
        return False, f"task-log: no task log/cadence (events={len(hist)}, reply={'yes' if state['reply'] else 'no'})"
    gaps = [round(hist[i + 1][0] - hist[i][0], 2) for i in range(len(hist) - 1)]
    peak = max(s for _, s, _ in hist)
    median = sorted(gaps)[len(gaps) // 2]
    # 256KiB 上限 + 截断标记, 允许 1KiB 余量; 低于 200KiB 说明根本没截断
    if not (200 * 1024 <= peak <= _BG_CAP + 1024):
        return False, f"task-log: peak {peak}B outside [200KiB, 256KiB] ({gaps})"
    # 4s 节流: 中位数落在 2.5~6s; 单次间隔最多 7s(调度抖动), 完成时最后一次可能更短
    if not (2.5 <= median <= 6.0) or max(gaps) > 7.0:
        return False, f"task-log: gaps {gaps} not ~4s (median {median})"
    return True, f"task-log 4s cap: gaps={gaps} peak={peak}B"


_PASTE_PS = r"""Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$bmp = New-Object System.Drawing.Bitmap 120, 80
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.Clear([System.Drawing.Color]::CornflowerBlue)
$g.FillEllipse([System.Drawing.Brushes]::Orange, 20, 15, 60, 50)
$g.Dispose()
[System.Windows.Forms.Clipboard]::SetImage($bmp)
"""


def run_image_paste_probe(binary: Path) -> tuple[bool, str]:
    """剪贴板图片粘贴回归: #16 桩曾读过期栈槽 => promptChevron 渲染野指针 => nil deref 崩溃。

    input=agy.exe 路径; output=(是否通过, 说明);
    预期=TUI 走到输入框后 Ctrl+V 粘贴剪贴板图片, 进程仍存活并出现 `media attached` 行。
    副作用: 会把剪贴板换成一张 120x80 测试图(调用方自负)。
    为什么不能只靠站点探针: 机械层只校验字节, 栈槽是否随版本漂移只有真渲染才暴露。
    """
    script = Path(tempfile.mkdtemp(prefix="agy-paste-")) / "clip.ps1"
    script.write_text(_PASTE_PS, encoding="utf-8")
    try:
        subprocess.run(["powershell", "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass",
                        "-File", str(script)], capture_output=True, timeout=120)
    finally:
        shutil.rmtree(script.parent, ignore_errors=True)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Gemini)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(tempfile.mkdtemp(prefix="agy-paste-run-"))
    workspace = root / "work"
    workspace.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGY_", "GEMINI_", "GOOGLE_"))}
    env.update(
        GEMINI_API_KEY="probe", GOOGLE_GEMINI_BASE_URL=f"http://127.0.0.1:{server.server_port}",
        AGY_CLI_DISABLE_AUTO_UPDATE="true", AGY_CLI_AUTO_COMPACT_OVERRIDE="512K",
        TERM="xterm-256color", COLORTERM="truecolor",
    )
    settings = {"modelProvider": "", "model": "gemini-4-hydrogen-high", "verbosity": "high",
                "showThinking": False, "showTips": False}
    argv = [str(binary), f"--app_data_dir={_state_subdir(root / 'state')}", "--settings", json.dumps(settings)]
    proc, q, raw, stop = _spawn_pty(argv, workspace, env)
    screen = Screen()

    def pump(seconds: float) -> None:
        deadline = time.time() + seconds
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                return
            try:
                chunk = q.get(timeout=remain)
            except queue.Empty:
                return
            if chunk is None or chunk.startswith("<READ_ERROR:"):
                return
            if "\x1b]11;?" in chunk:
                if not _write_or_close(proc, "\x1b]11;rgb:0000/0000/0000\x1b\\"):
                    return
            if "\x1b[c" in chunk or "\x1b[0c" in chunk:
                if not _write_or_close(proc, "\x1b[?62;22c"):
                    return
            if "\x1b[6n" in chunk:
                if not _write_or_close(proc, f"\x1b[{screen.row + 1};{min(screen.col, COLS - 1) + 1}R"):
                    return
            screen.feed(chunk)

    alive = False
    try:
        pump(6)
        for _n, keys, wait in ONBOARDING:
            if not _write_or_close(proc, keys):
                break
            pump(wait)
        pump(2)
        _write_or_close(proc, "\x16")          # Ctrl+V = 粘贴剪贴板图片
        pump(10)
    finally:
        try:
            alive = proc.isalive()
        except Exception:
            alive = False
        text = raw.decode("utf-8", "replace")
        stop.set()
        try:
            proc.terminate(force=True)
        except (OSError, EOFError):
            pass
        server.shutdown()
        server.server_close()
        shutil.rmtree(root, ignore_errors=True)

    if not alive or "panic" in text.lower():
        return False, f"image paste: crashed (alive={alive}, panic={'panic' in text.lower()})"
    if "media attached" not in text:
        return False, "image paste: TUI alive but no 'media attached' line (clipboard/keybinding?)"
    return True, "image paste: TUI alive, media attached rendered"


# --- blocked turn TUI probe ---------------------------------------------------------------------

# 内容审查两种落点在 TUI 里的期望: finishReason 那条带正文, HTTP 400 那条没有正文可留。
BLOCKED_WARN = "blocked by content safety filters"
BLOCKED_BODY = "（开始输出）（应显示的正文）"
BLOCKED_400_MSG = (
    "Your previous response was blocked by content safety filters: The model output could not be "
    "generated. This output contains sensitive words that violate Google's Generative AI Prohibited "
    "Use policy."
)


def _blocked_handler(mode: str, counter: dict) -> type:
    """造 mock handler: 主生成请求按 mode 答, 其它请求回 Title。

    input=mode("finish" 内容审查 / "http400" 服务端拒绝) + counter; output=handler 类;
    预期=只有 "streamGenerateContent" 且请求体 >= 12000 字节才算主生成(与 run_live_probe 同判据)。
    """

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_: object) -> None:
            pass

        def _send(self, body: bytes, ctype: str) -> None:
            self.send_response(200)
            self.send_header("content-type", ctype)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
            if not ("streamGenerateContent" in self.path and len(json.dumps(body)) >= 12000):
                reply = json.dumps({
                    "candidates": [{"content": {"role": "model", "parts": [{"text": "Title"}]},
                                    "finishReason": "STOP"}],
                    "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 1,
                                      "totalTokenCount": 11},
                }).encode()
                if "streamGenerateContent" in self.path:
                    self._send(b"data: " + reply + b"\n\n", "text/event-stream")
                else:
                    self._send(reply, "application/json")
                return
            counter["main"] += 1
            if mode == "http400":
                payload = json.dumps({"error": {"code": 400, "message": BLOCKED_400_MSG,
                                                "status": "INVALID_ARGUMENT"}}).encode()
                self.send_response(400)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            chunks = [
                {"candidates": [{"content": {"role": "model", "parts": [{"text": BLOCKED_BODY}]}}]},
                {"candidates": [{"content": {"role": "model", "parts": []},
                                 "finishReason": "PROHIBITED_CONTENT"}]},
            ]
            self._send(b"".join(b"data: " + json.dumps(c, ensure_ascii=False).encode() + b"\n\n"
                                for c in chunks), "text/event-stream")

    return Handler


def _blocked_tui_session(binary: Path, mode: str, wait: float = 12.0) -> tuple[list[str], list[int], bool]:
    """跑一次被拦会话: onboarding -> 第 1 轮 -> 第 2 轮。

    input=binary + mode + 每轮等待秒数;
    output=(第1/2轮屏幕可见文本, [轮1时主请求数, 轮2后主请求数], pty 是否关闭);
    预期=只读; 主请求数在轮2后 +1 说明会话真的还活着。
    """
    counter = {"main": 0}
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _blocked_handler(mode, counter))
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    root = Path(tempfile.mkdtemp(prefix=f"agy-blocked-{mode}-"))
    workspace = root / "work"
    workspace.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGY_", "GEMINI_", "GOOGLE_"))}
    env.update(
        TERM="xterm-256color", COLORTERM="truecolor",
        AGY_CLI_DISABLE_AUTO_UPDATE="true", AGY_CLI_AUTO_COMPACT_OVERRIDE="512K",
        AGY_LLM_GATEWAY_URL=f"http://127.0.0.1:{server.server_port}",
        AGY_LLM_GATEWAY_API_KEY="probe", AGY_LLM_GATEWAY_WIRE_PROTOCOL="genai",
        AGY_LLM_GATEWAY_MODELS="gemini-4-hydrogen-high", AGY_CACHE_MAX_TOUCHES="12",
    )
    settings = {"modelProvider": "", "model": "gemini-4-hydrogen-high", "verbosity": "high",
                "showThinking": False, "showTips": False}
    argv = [str(binary), f"--app_data_dir={_state_subdir(root / 'state')}", "--settings", json.dumps(settings)]
    proc, q, raw, stop = _spawn_pty(argv, workspace, env)
    screen = Screen()
    closed = [False]

    def pump(seconds: float) -> None:
        deadline = time.time() + seconds
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                return
            try:
                chunk = q.get(timeout=remain)
            except queue.Empty:
                return
            if chunk is None:
                closed[0] = True
                return
            if chunk.startswith("<READ_ERROR:"):
                closed[0] = True
                return
            if "\x1b]11;?" in chunk:
                if not _write_or_close(proc, "\x1b]11;rgb:0000/0000/0000\x1b\\"):
                    closed[0] = True
                    return
            if "\x1b[c" in chunk or "\x1b[0c" in chunk:
                if not _write_or_close(proc, "\x1b[?62;22c"):
                    closed[0] = True
                    return
            if "\x1b[6n" in chunk:
                if not _write_or_close(proc, f"\x1b[{screen.row + 1};{min(screen.col, COLS - 1) + 1}R"):
                    closed[0] = True
                    return
            screen.feed(chunk)

    def plain() -> str:
        """屏幕可见文本(去掉带样式的 run 行)。"""
        return "\n".join(ln for ln in screen.dump().splitlines() if "~ [" not in ln)

    screens: list[str] = []
    mains: list[int] = []
    try:
        pump(4)
        # gateway 模式的引导页是"信任/继续/完成"这类确认: 见到就回车, 直到输入框出现。
        # 不能按固定次数连按 —— 信任页在慢机/冷启动时可能 6 秒后才上屏。
        # 不用 ONBOARDING 的箭头序列: 那套是给 --settings modelProvider=gemini 的页面顺序调的,
        # 这里的向下箭头会落到 "Do you trust" 的 "No, exit" 上。
        deadline = time.time() + 25
        while not closed[0] and time.time() < deadline:
            dump = screen.dump()
            if "? for shortcuts" in dump:
                break
            if any(k in dump for k in ("Do you trust", "Continue", "Next", "Accept", "Theme", "Done")):
                if not _write_or_close(proc, "\r"):
                    closed[0] = True
                    break
            pump(1.5)
        for text in ("hello\r", "again\r"):
            if closed[0] or not _write_or_close(proc, text):
                closed[0] = True
                break
            pump(wait)
            screens.append(plain())
            mains.append(counter["main"])
    finally:
        stop.set()
        try:
            proc.terminate(force=True)
        except (OSError, EOFError):
            pass
        server.shutdown()
        server.server_close()
        shutil.rmtree(root, ignore_errors=True)
    if len(screens) < 2:
        screens += [""] * (2 - len(screens))
    if len(mains) < 2:
        mains += [mains[-1] if mains else 0] * (2 - len(mains))
    return screens, mains, closed[0]


def run_blocked_tui_probe(binary: Path) -> tuple[bool, str]:
    """TUI 里两种内容审查形态: 正文保留(如有) + ⚠ 显示 + 不重试 + 会话存活。

    input=二进制路径; output=(ok, detail); 预期=只读, 走本地 gateway mock, 不碰真实账号。
    为什么加这一相: 补丁的最终效果是界面, 机械层和 --print 都看不到 TUI 的渲染结果。
    """
    problems: list[str] = []
    notes: list[str] = []
    for mode in ("finish", "http400"):
        screens, mains, closed = _blocked_tui_session(binary, mode)
        turn1, turn2 = screens
        has_warn = BLOCKED_WARN in turn1
        has_body = BLOCKED_BODY in turn1
        if closed:
            problems.append(f"{mode}: TUI exited")
        if not has_warn:
            problems.append(f"{mode}: turn 1 shows no ⚠")
        if mode == "finish" and not has_body:
            problems.append(f"{mode}: turn 1 lost the body")
        if mains[0] != 1:
            problems.append(f"{mode}: turn 1 sent {mains[0]} requests (retried?)")
        if mains[1] != 2:
            problems.append(f"{mode}: turn 2 did not run (main={mains[1]})")
        notes.append(f"{mode}: body={has_body} warn={has_warn} req={mains[0]}->{mains[1]} closed={closed}")
    if problems:
        return False, "blocked-tui: " + "; ".join(problems)
    return True, "blocked-tui: " + " | ".join(notes)


def rehearse(stock: Path | None, old: Path | None, workdir: Path | None, no_tui: bool) -> int:
    """Rehearse an upgrade on copies and report, step by step, whether the patch still holds."""
    report: list[tuple[str, str, str]] = []

    def step(name: str, verdict: str, detail: str) -> None:
        report.append((name, verdict, detail))
        print(f"\n== {name}: {verdict}  {detail}", flush=True)

    def finish() -> int:
        print("\n" + "=" * 100)
        for name, verdict, detail in report:
            print(f"{verdict:6s} {name:18s} {detail[:160]}")
        bad = [v for _, v, _ in report if v in ("FAIL", "REVIEW")]
        to_read = sum(v == "READ" for _, v, _ in report)
        print("=" * 100 + f"\ncopies kept in {workdir}")
        if not bad:
            print("The patch holds" + (f"; {to_read} step(s) marked READ show what upstream changed." if to_read else ".") + " To upgrade: README.md §3.")
        return 1 if bad else 0

    old = old or patch_agy.backup_path_for(DEFAULT_BINARY)
    if not old.exists():
        raise SystemExit(f"{old} is missing: give the previous release's clean binary with --old")
    # 调用方拥有 --dir; 所有写入/清理都留在它下面新开的私有子目录里(上游语义, 防误删调用方文件)。
    if workdir is not None:
        workdir.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="agy-rehearsal-", dir=workdir)).resolve()
    if stock is None:
        fetch = subprocess.run([sys.executable, "-I", str(capture_prompt.REPO / "check_agy_update.py"), "--fetch", str(workdir / "release")],
                               capture_output=True, text=True)
        print(fetch.stdout.strip())
        if fetch.returncode == 0:  # up to date: nothing to rehearse
            workdir.rmdir()  # no release was downloaded, so the private directory is empty
            print("No upgrade available. No rehearsal was run.")
            return 0
        unpacked = re.search(r"^Verified and unpacked: (.+)$", fetch.stdout, re.M)
        if fetch.returncode != 1 or not unpacked:
            raise SystemExit(f"check_agy_update.py failed: {fetch.stderr.strip()}")
        stock = Path(unpacked.group(1))
    new_bin, new_orig, version = _stage(stock, workdir / "new")
    old_bin, old_orig, old_version = _stage(old, workdir / "old")
    print(f"rehearsing v{old_version} -> v{version} in {workdir}")

    # 1. What upstream ships. A site whose behavior the release now has should retire, even if it still resolves.
    print(f"\n-- wire, stock v{version}")
    stock_wire = run_wire(new_orig, WIRE_MODELS)
    rejected = [m for m, v in stock_wire.items() if v.startswith("FAILED")]
    step("stock wire", "ok" if not rejected else "READ", f"{len(stock_wire) - len(rejected)} of {len(stock_wire)} picker IDs are built in" + (f"; not: {', '.join(rejected)}" if rejected else ""))

    # 2. Templates and the rendered prompt.
    verdict, detail = _scaffold_templates(new_orig, version, old_version)
    step("templates", verdict, detail)
    if verdict == "ok":
        step("stock prompt", *_stock_prompt(new_orig, version, old_orig, old_version))

    # 3. Every resolver, so that one moved anchor does not hide the rest.
    new_data, old_data = new_orig.read_bytes(), old_orig.read_bytes()
    new_groups = patch_agy.resolve_site_groups(new_data, version, strict=True)
    old_groups = patch_agy.resolve_site_groups(old_data, old_version, strict=True)
    broken = 0
    print(f"\n-- sites by group, v{old_version} -> v{version}")
    for name, result in new_groups.items():
        before = old_groups.get(name)
        was = "failed" if isinstance(before, Exception) else str(len(before or ()))
        if isinstance(result, Exception):
            broken += 1
            print(f"  RE-AUTHOR  {name:20s} {was:>3} -> ?   {type(result).__name__}: {result}")
        else:
            dirty = [s.name for s in result if patch_agy.site_state(new_data, s) != "unpatched"]
            broken += bool(dirty)
            verdict = "RE-AUTHOR" if dirty else "retired" if was not in ("0", "failed") and not result else "keep"
            print(f"  {verdict:10s} {name:20s} {was:>3} -> {len(result):<3}" + (f" stock bytes unknown at: {dirty[0]}" if dirty else ""))
    if broken:
        step("resolve", "FAIL", f"{broken} group(s) to re-author; read references/context-window-patch.md §5 first")
        return finish()
    sites = patch_agy.resolve_patch_sites(new_data, version, strict=True)
    step("resolve", "ok", f"{len(sites)} sites resolve on the clean v{version}")

    # 4. Stock code that moved: the review that --status cannot do.
    print(f"\n-- sites, v{old_version} -> v{version}")
    flagged = compare_sites(old_orig, new_orig)
    unreviewed = patch_agy.unreviewed_shapes(new_data, sites)
    if unreviewed:
        step("stock shapes", "REVIEW", f"{len(unreviewed)} site(s) show stock code of a new shape: {'; '.join(unreviewed)}. "
             f"Read them above and in a disassembly, then: patch_agy.py --accept-shapes --binary {new_bin}, and rehearse again with --stock {new_orig} --dir {workdir}")
        return finish()
    step("stock shapes", "ok", f"every code site has a reviewed shape; {flagged} differ from v{old_version} only in a frame slot, field or address (listed above)")

    # 5. Patch the copy.
    patch_agy.apply_patch(new_bin)
    state = patch_agy.inspect_binary(new_bin)[0]
    signed = subprocess.run(["codesign", "-v", str(new_bin)], capture_output=True).returncode == 0
    runs = subprocess.run([str(new_bin), "--version"], capture_output=True, text=True).stdout.strip() == version
    step("apply", "ok" if state == "patched" and signed and runs else "FAIL", f"state {state}, signature {'valid' if signed else 'INVALID'}, {'runs' if runs else 'DOES NOT RUN'}")
    if report[-1][1] != "ok":
        return finish()

    # 6. The patched copy, as it is used.
    print(f"\n-- wire, patched v{version}")
    patched_wire = run_wire(new_bin, WIRE_MODELS)
    rejected = [m for m, v in patched_wire.items() if v.startswith("FAILED")]
    differs = [m for m in WIRE_MODELS if patched_wire[m] != stock_wire[m]]
    step("patched wire", "FAIL" if rejected else "ok",
         f"rejected: {', '.join(rejected)}" if rejected else
         "every picker ID sends a request" + (f"; the patch changes: {', '.join(differs)}" if differs else ", the same as stock"))

    if no_tui:
        step("screens", "skip", "--no-tui")
        return finish()
    try:
        patch_agy.apply_patch(old_bin)
        settings = {"modelProvider": "gemini", "model": "Gemini 4 Hydrogen (High)", "showTips": False}
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_old = pool.submit(run_tui, old_bin, workdir / "screens-old", settings)
            f_new = pool.submit(run_tui, new_bin, workdir / "screens-new", settings)
            f_old.result()
            f_new.result()
    except OSError as exc:
        step("screens", "skip", f"no pty ({exc}); run outside the sandbox")
        return finish()
    print(f"\n-- screens, patched v{old_version} -> patched v{version}")
    changed = diff_snapshots(workdir / "screens-old", workdir / "screens-new")
    step("screens", "READ" if changed else "ok",
         f"{changed} screen(s) differ from patched v{old_version} (above): tell upstream's changes from ours" if changed else f"identical to patched v{old_version}")
    live_ok, live_detail = run_live_probe(new_bin)
    step("live probe", "ok" if live_ok else "FAIL", live_detail)
    return finish()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    wire = sub.add_parser("wire", help="the request each model ID sends")
    wire.add_argument("models", nargs="*", default=WIRE_MODELS)
    wire.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    tui = sub.add_parser("tui", help="screen snapshots of a canned session")
    tui.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    tui.add_argument("--out", type=Path, help="snapshot directory (default: .cache/probe/v<version>)")
    tui.add_argument("--against", type=Path, help="diff the snapshots against this earlier run")
    tui.add_argument("--settings", type=json.loads, default={}, help="extra settings.json keys, as JSON")
    live = sub.add_parser("live", help="verify SessionId, keepalive telemetry, DEC 2031, /thinking orthogonality, and task-log 4s cap")
    live.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    live.add_argument("--ka-wait", action="store_true",
                      help="idle 290s after turn 1 so the keepalive ping actually fires; assert it reached the gateway (~7 min)")
    live.add_argument("--skip-task-log", action="store_true",
                      help="skip the background-task-log phase (needs a real tool execution, ~60s)")
    live.add_argument("--image-paste", action="store_true",
                      help="also paste a clipboard image into the TUI (regression for the #16 stack-slot drift; "
                           "REPLACES your clipboard with a test bitmap)")
    live.add_argument("--blocked-tui", action="store_true",
                      help="also drive two blocked turns in the TUI (body kept + ⚠ shown + no retry; ~45s)")
    reh = sub.add_parser("rehearse", help="rehearse an upgrade on copies: fetch, resolve, patch, probe")
    reh.add_argument("--stock", type=Path, help="a clean binary of the new release (default: fetch it if one is newer)")
    reh.add_argument("--old", type=Path, help="the clean binary to compare with (default: the installed version's .orig)")
    reh.add_argument("--dir", type=Path, help="working directory for the copies (default: a new temp dir)")
    reh.add_argument("--no-tui", action="store_true", help="skip the screen probe (it needs a pty)")
    sites = sub.add_parser("sites", help="compare every patch site of two clean binaries")
    sites.add_argument("old", type=Path)
    sites.add_argument("new", type=Path)
    args = ap.parse_args()

    if args.command == "wire":
        return 1 if any(v.startswith("FAILED") for v in run_wire(args.binary, args.models).values()) else 0
    if args.command == "live":
        ok, detail = run_live_probe(args.binary, ka_wait=args.ka_wait)
        if not args.skip_task_log:
            ok2, detail2 = run_task_log_probe(args.binary)
            ok = ok and ok2
            detail += " | " + detail2
        if args.image_paste:
            ok3, detail3 = run_image_paste_probe(args.binary)
            ok = ok and ok3
            detail += " | " + detail3
        if args.blocked_tui:
            ok4, detail4 = run_blocked_tui_probe(args.binary)
            ok = ok and ok4
            detail += " | " + detail4
        print(("ok: " if ok else "FAIL: ") + detail)
        return 0 if ok else 1
    if args.command == "rehearse":
        return rehearse(args.stock, args.old, args.dir, args.no_tui)
    if args.command == "sites":
        compare_sites(args.old, args.new)
        return 0
    version = subprocess.run([str(args.binary), "--version"], capture_output=True, text=True).stdout.strip()
    out = args.out or capture_prompt.REPO / ".cache/probe" / f"v{version}"
    settings = {"modelProvider": "gemini", "model": "Gemini 4 Hydrogen (High)", "showTips": False, **args.settings}
    run_tui(args.binary, out, settings)
    print(f"wrote {out}")
    return 1 if args.against and diff_snapshots(args.against, out) else 0


if __name__ == "__main__":
    sys.exit(main())
