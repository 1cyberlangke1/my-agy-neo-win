#!/usr/bin/env python3
"""Windows(x86-64) agy 二进制补丁器 —— 兼容 shim。

输入/输出/预期与拆分前完全一致；实现已按语义域搬到 win/agy_patch_win/ 包。
保留本文件只为 sites_diff_win.py 的 `import patch_agy_win as pw` 契约。
"""
from __future__ import annotations
import sys
import pathlib

_HERE = pathlib.Path(__file__).resolve().parent
for _p in (str(_HERE), str(_HERE.parent)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from agy_patch_win import *  # noqa: F401,F403
from agy_patch_win import main  # noqa: F401

if __name__ == "__main__":
    raise SystemExit(main())
