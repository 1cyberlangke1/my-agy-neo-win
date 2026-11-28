"""Cross-platform helpers for the consult_gemini hub (Unix + Windows).

All platform-specific branches live here so the upstream hub/service files stay
close to their original shape. On Unix every helper delegates to the exact
original primitive; on Windows it substitutes an equivalent that avoids the
known traps (os.kill(pid, 0) terminates on Windows, the Selector loop has no
connect_read_pipe, asyncio has no AF_UNIX server on Windows, fcntl is absent).
"""
from __future__ import annotations

import asyncio
import os
import pathlib
import subprocess
from typing import Any, Callable, Coroutine

IS_WINDOWS = os.name == "nt"

# The hub server hands each accepted stream to a handler with this signature.
HubHandler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Coroutine[Any, Any, None]]


def default_agy_bin() -> str:
    """Return the platform-correct default path to the agy binary.

    Unix: ~/.gemini/bin/agy (the hub-wrapper script). Windows: the installed
    %LOCALAPPDATA%/agy/bin/agy.exe. Callers still let AGY_BIN override this.
    """
    if IS_WINDOWS:
        local = os.environ.get("LOCALAPPDATA") or str(pathlib.Path.home() / "AppData" / "Local")
        return str(pathlib.Path(local) / "agy" / "bin" / "agy.exe")
    return str(pathlib.Path.home() / ".gemini/bin/agy")


def install_event_loop_policy() -> None:
    """Call before asyncio.run(): the MCP stdio server needs
    loop.connect_read_pipe(sys.stdin.buffer), which on Windows only the
    Proactor loop implements (Selector raises NotImplementedError). The
    Proactor loop also covers the hub daemon's TCP server and subprocess
    spawning, so it is set explicitly on Windows; Unix keeps the default.

    Input: none (reads process platform). Output: none.
    Expected: on Windows the global loop policy becomes WindowsProactor;
    on Unix the default policy is left untouched.
    """
    if IS_WINDOWS and hasattr(asyncio, "WindowsProactorEventLoopPolicy"):
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())


async def connect_stdin_reader(reader: asyncio.StreamReader) -> None:
    """Attach sys.stdin.buffer to `reader` for the MCP stdio server.

    Unix: loop.connect_read_pipe as before. Windows: neither loop can do it —
    Selector has no connect_read_pipe at all, and the Proactor's IOCP rejects
    the synchronous anonymous pipes subprocess.PIPE creates (WinError 6) — so
    a daemon thread pumps the buffer into the reader via call_soon_threadsafe.

    Input: the StreamReader the caller reads lines from. Output: none.
    Expected: reader.readline() yields every stdin line on both platforms;
    feed_eof() on EOF/error so the read loop terminates like the Unix path.
    """
    import sys
    import threading

    loop = asyncio.get_running_loop()
    if not IS_WINDOWS:
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, sys.stdin.buffer)
        return

    def pump() -> None:
        try:
            while True:
                chunk = sys.stdin.buffer.read1(65536)
                if not chunk:
                    break
                loop.call_soon_threadsafe(reader.feed_data, chunk)
        except OSError:
            pass
        finally:
            loop.call_soon_threadsafe(reader.feed_eof)

    threading.Thread(target=pump, daemon=True, name="mcp-stdin").start()


def spawn_detached(argv: list[str], cwd: str, env: dict[str, str]) -> subprocess.Popen:
    """Spawn a background daemon detached from this process.

    Input: argv/cwd/env as the original hub passed to Popen.
    Output: the Popen handle (immediately discarded by the caller).
    Expected: the child survives its parent's exit on both platforms.
    """
    kwargs: dict[str, Any] = dict(
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if IS_WINDOWS:
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(argv, **kwargs)


def install_stop_signals(stop_event: asyncio.Event) -> None:
    """Wire SIGTERM/SIGINT to stop_event on platforms whose loop supports it.

    Input: the daemon's asyncio.Event. Output: none.
    Expected: Unix installs loop signal handlers; Windows falls back to a
    plain signal.signal for SIGINT (idle shutdown covers the rest).
    """
    import signal

    if IS_WINDOWS:
        # ProactorEventLoop.add_signal_handler raises NotImplementedError.
        try:
            signal.signal(signal.SIGINT, lambda *_: stop_event.set())
        except (ValueError, OSError):
            pass
        return
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop_event.set)


def process_alive(pid: int) -> bool:
    """Return True iff pid refers to a live process (probe only, never kill).

    Input: an integer OS pid. Output: bool.
    Expected: Unix uses kill(pid, 0) as before; Windows uses OpenProcess +
    GetExitCodeProcess, because os.kill(pid, 0) TERMINATES the process there.
    """
    if not IS_WINDOWS:
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    import ctypes
    from ctypes import wintypes

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return False
    try:
        code = wintypes.DWORD()
        ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        return bool(ok) and code.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


class InstanceLock:
    """Single-instance advisory file lock (context manager).

    Unix: fcntl.flock(LOCK_EX/LOCK_UN) on the lock file.
    Windows: msvcrt.locking(LK_LOCK/LK_UNLCK) on its first byte.
    Input: lock file path. Expected: mutually exclusive with a second holder.
    """

    def __init__(self, path: pathlib.Path) -> None:
        self.path = path
        self._fd: Any = None

    def __enter__(self) -> "InstanceLock":
        self._fd = open(self.path, "w+")
        if IS_WINDOWS:
            import msvcrt

            self._fd.seek(0)
            self._fd.write("\0")
            self._fd.flush()
            self._fd.seek(0)
            msvcrt.locking(self._fd.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(self._fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._fd is None:
            return
        try:
            if IS_WINDOWS:
                import msvcrt

                self._fd.seek(0)
                msvcrt.locking(self._fd.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fd, fcntl.LOCK_UN)
        finally:
            self._fd.close()
            self._fd = None


async def start_hub_server(handler: HubHandler, addr_path: pathlib.Path) -> asyncio.AbstractServer:
    """Start the hub listener and publish its address at addr_path.

    Unix: AF_UNIX socket at addr_path (mode 0600), as before.
    Windows: TCP loopback on an ephemeral port; 'host:port' is written to
    addr_path so clients can discover it.
    Input: connection handler + address file path. Output: the server object.
    """
    limit = 64 * 1024 * 1024
    if IS_WINDOWS:
        server = await asyncio.start_server(handler, "127.0.0.1", 0, limit=limit)
        port = server.sockets[0].getsockname()[1]
        addr_path.write_text(f"127.0.0.1:{port}", encoding="ascii")
        return server
    try:
        addr_path.unlink()
    except OSError:
        pass
    server = await asyncio.start_unix_server(handler, path=str(addr_path), limit=limit)
    os.chmod(addr_path, 0o600)
    return server


async def hub_connect(addr_path: pathlib.Path, limit: int = 64 * 1024 * 1024) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a client stream to the hub.

    Unix: open_unix_connection(addr_path). Windows: read 'host:port' from the
    address file and open_connection to loopback.
    Input: address file path + stream limit. Output: (reader, writer).
    """
    if IS_WINDOWS:
        host, port = addr_path.read_text(encoding="ascii").strip().rsplit(":", 1)
        return await asyncio.open_connection(host, int(port), limit=limit)
    return await asyncio.open_unix_connection(str(addr_path), limit=limit)


def cleanup_addr(addr_path: pathlib.Path) -> None:
    """Remove the address file on shutdown (Unix socket / Windows port file).

    Input: address file path. Output: none. Expected: never raises on absence.
    """
    try:
        addr_path.unlink()
    except OSError:
        pass


def link_or_copy_token(src: pathlib.Path, dst: pathlib.Path) -> None:
    """Make ACP see the CLI OAuth token.

    Unix: symlink as before. Windows: copy2 (symlinks need developer mode).
    Input: source/destination token paths. Output: none. Best effort.
    """
    import shutil

    if IS_WINDOWS:
        try:
            shutil.copy2(src, dst)
        except OSError:
            pass
    else:
        try:
            dst.symlink_to(src)
        except OSError:
            pass


def sqlite_readonly_uri(path: pathlib.Path) -> str:
    """Build a sqlite read-only URI that works on both platforms.

    Input: database path. Output: 'file:...?mode=ro' URI string.
    Windows needs Path.as_uri() so drive letters/backslashes are escaped.
    """
    if IS_WINDOWS:
        return f"{path.resolve().as_uri()}?mode=ro"
    return f"file:{path}?mode=ro"
