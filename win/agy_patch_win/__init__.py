"""Windows(x86-64) agy 二进制补丁器 —— 按语义域拆分的实现包。

共享基础设施: base(常量/形状/低层x64/caves/死区)
语义域 resolver: cortex / palette / tui_styles / thoughts / pending / keepalive
调度: registry(resolve_sites)   CLI: ops(cmd_*/main)
上层 win/patch_agy_win.py 是兼容 shim, 保持 sites_diff_win.py 的 import 契约。
"""
from .registry import resolve_sites
from .ops import (
    check_site, read_binary, cmd_status, cmd_probe, cmd_accept_shapes,
    cmd_apply, cmd_revert, main,
)
from .base import PatchError, SITES_PATH, SHAPES_PATH, DEFAULT_BINARY, BACKUP_SUFFIX, load_sites

__all__ = [
    "resolve_sites", "check_site", "read_binary", "cmd_status", "cmd_probe",
    "cmd_accept_shapes", "cmd_apply", "cmd_revert", "main", "PatchError",
    "SITES_PATH", "SHAPES_PATH", "DEFAULT_BINARY", "BACKUP_SUFFIX", "load_sites",
]
