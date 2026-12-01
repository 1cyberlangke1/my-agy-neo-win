from __future__ import annotations
import hashlib
import json
import pathlib
import struct
import sys
import patch_agy
import pe_backend
import x64codec

_PKG = pathlib.Path(__file__).resolve().parent
_WIN = _PKG.parent
_REPO = _WIN.parent
for _p in (str(_WIN), str(_REPO)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from .base import (
    PatchError,
    SHAPES_PATH,
    encode_return_const,
    load_sites,
    unreviewed_shapes,
    verify_anchor,
)
from .cortex import _resolve_site7b, _resolve_auto_compact_default, _resolve_auto_update_disable
from .palette import _resolve_site34
from .tui_styles import _resolve_mark_redirect, _resolve_site21, _resolve_site58, _resolve_site_palette, _resolve_site26, _resolve_site22, _resolve_site16, _resolve_site14, _resolve_site17, _resolve_site24
from .thoughts import _resolve_site53, _resolve_site54
from .pending import _resolve_site49k, _resolve_site49, _resolve_site49h, _resolve_site56, _resolve_site50, _resolve_site51
from .keepalive import _resolve_keepalive, _resolve_keepalive_routing, _resolve_keepalive_gateway_models
from .color_scheme import resolve_color_scheme
def resolve_sites(data: bytes, check_shapes: bool = True) -> list[tuple[dict, int, bytes]]:
    """定位并验证所有站点。input=PE 字节; output=[(站点配置, 文件偏移, 补丁字节)]; 预期=失败快速报错。"""
    funcs = pe_backend.locate_target_functions_pe(data)
    # #21 需要 lipgloss 内部方法(非上游 TARGET_SYMBOLS), 单独按短名补齐。
    funcs.update(
        pe_backend.locate_symbols_pe(
            data,
            {
                "lipgloss.(*Style).set",
                "lipgloss.Color",
                "ansi.IndexedColor.RGBA",
                "ansi.(*IndexedColor).RGBA",
                "store.(*Manager).notify",
                "store.(*Manager).RerenderAll",
                "quick.Highlight",
                "render.SharedStyles",
                "ansi.(*CodeBlockElement).Render",
                "render.HighlightCode",
                "render.newMarkdownInputs",
                "render.(*markdownCache).render",
                # v1.5.19 上游新增组(work-efficiently / subagent-models): 短名未进 TARGET_SYMBOLS, 按全名补齐。
                "mixins.(*WorkEfficientlySection).ShouldInclude",
                "prehooks.newWorkEfficientlyReminderHook.func1",
                "cortex.(*CascadeManager).populatePlatformModels",
                "modelutils.SubagentModelsFromAvailableModels",
            },
        )
    )
    resolved: list[tuple[dict, int, bytes]] = []
    for cfg in load_sites():
        sid = cfg["id"]
        strategy = cfg.get("strategy")
        if strategy == "return_const":
            symbol = cfg["symbol"]
            if symbol not in funcs:
                raise PatchError(f"[{sid}] 符号 {symbol} 未在 Windows 版定位到")
            off = funcs[symbol][0]
            patch = encode_return_const(int(cfg.get("value", 0)))
            # 锚点放在补丁字节之后, apply 前后都不变; skip 可由数据显式指定(默认补丁长度)
            skip = int(cfg.get("verify_after_off", len(patch)))
            verify_anchor(data, off, cfg.get("verify_after", ""), sid, skip=skip)
            resolved.append((cfg, off, patch))
        elif strategy == "replace_bytes":
            # 定点等长字节替换: func_off=相对函数起点偏移, patched=目标字节,
            # original=原始字节(apply 前后二选一校验, 防漂移), verify_after_off=锚点相对 func_off 偏移。
            symbol = cfg["symbol"]
            if symbol not in funcs:
                raise PatchError(f"[{sid}] 符号 {symbol} 未在 Windows 版定位到")
            func_off = cfg["func_off"]
            func_off = int(func_off, 0) if isinstance(func_off, str) else int(func_off)
            off = funcs[symbol][0] + func_off
            patch = bytes.fromhex(cfg["patched"])
            orig_hex = cfg.get("original")
            if orig_hex:
                cur = bytes(data[off : off + len(patch)])
                orig = bytes.fromhex(orig_hex)
                if cur != orig and cur != patch:
                    raise PatchError(
                        f"[{sid}] 原始字节漂移@{hex(off)}: 期望 {orig.hex()} 或 {patch.hex()}, 实际 {cur.hex()}"
                    )
            skip = int(cfg.get("verify_after_off", len(patch)))
            verify_anchor(data, off, cfg.get("verify_after", ""), sid, skip=skip)
            resolved.append((cfg, off, patch))
        elif strategy == "replace_at":
            # 绝对文件偏移等长替换(用于 .rdata 字符串数据, 无函数符号):
            # anchor=定位用的唯一上下文字节(hex), anchor_off=目标在上下文内偏移,
            # delta_off=补丁相对 anchor 起点的偏移, original/patched=等长字节。
            anchor = bytes.fromhex(cfg["anchor"])
            hits = []
            pos = 0
            while True:
                i = data.find(anchor, pos)
                if i < 0:
                    break
                hits.append(i)
                pos = i + 1
            _to_int = lambda v: int(v, 0) if isinstance(v, str) else int(v)
            aoff = _to_int(cfg.get("anchor_off", 0))
            doff = _to_int(cfg.get("delta_off", aoff))
            patch = bytes.fromhex(cfg["patched"])
            orig = bytes.fromhex(cfg["original"])
            # 锚点可能命中多处(如模板前缀): 用 original/patched 二选一在候选中筛出唯一位置,
            # 使 apply 前后(=original 或 =patched)都能定位 -> 幂等。
            candidates = []
            for h in hits:
                o = h + doff
                if bytes(data[o : o + len(patch)]) in (orig, patch):
                    candidates.append(o)
            if len(candidates) != 1:
                raise PatchError(
                    f"[{sid}] 锚点命中 {len(hits)} 处, 字节筛选后 {len(candidates)} 处(期望1): "
                    f"{[hex(h) for h in candidates]}"
                )
            off = candidates[0]
            resolved.append((cfg, off, patch))
        elif strategy == "mark_redirect":
            resolved.extend(_resolve_mark_redirect(data, funcs))
        elif strategy == "site34_cave":
            resolved.extend(_resolve_site34(data, funcs))
        elif strategy == "site21_bg":
            resolved.extend(_resolve_site21(data, funcs))
        elif strategy == "site58_leaves":
            resolved.extend(_resolve_site58(data, funcs))
        elif strategy == "site54_fold":
            resolved.extend(_resolve_site54(data, funcs))
        elif strategy == "site53_cot_block":
            resolved.extend(_resolve_site53(data, funcs))
        elif strategy == "site_palette":
            resolved.extend(_resolve_site_palette(data, funcs))
        elif strategy == "keepalive_telemetry":
            resolved.extend(_resolve_keepalive(data, funcs))
        elif strategy == "keepalive_routing":
            resolved.extend(_resolve_keepalive_routing(data, funcs))
        elif strategy == "keepalive_gateway_models":
            resolved.extend(_resolve_keepalive_gateway_models(data, funcs))
        elif strategy == "site7b_cave":
            resolved.extend(_resolve_site7b(data, funcs))
        elif strategy == "auto_compact_default":
            resolved.extend(_resolve_auto_compact_default(data, funcs))
        elif strategy == "auto_update_disable":
            resolved.extend(_resolve_auto_update_disable(data, funcs))
        elif strategy == "site22_chevron":
            resolved.extend(_resolve_site22(data, funcs))
        elif strategy == "site16_chevron_faint":
            resolved.extend(_resolve_site16(data, funcs))
        elif strategy == "site17_code_color":
            resolved.extend(_resolve_site17(data, funcs))
        elif strategy == "site14_selection_reverse":
            resolved.extend(_resolve_site14(data, funcs))
        elif strategy == "site24_fullwidth":
            resolved.extend(_resolve_site24(data, funcs))
        elif strategy == "site49k_blank_row":
            resolved.extend(_resolve_site49k(data, funcs, cfg))
        elif strategy == "site49_breathe":
            resolved.extend(_resolve_site49(data, funcs))
            resolved.extend(_resolve_site49h(data, funcs))
        elif strategy == "site56_verbs":
            resolved.extend(_resolve_site56(data, funcs))
        elif strategy == "site50_elapsed_aside":
            resolved.extend(_resolve_site50(data, funcs))
        elif strategy == "site26_sticky":
            resolved.extend(_resolve_site26(data, funcs))
        elif strategy == "site51_stub":
            resolved.extend(_resolve_site51(data, funcs, cfg))
        elif strategy == "color_scheme":
            # #46/#47 联动: 一个 resolver 产出两个站点(#47 leaf + #46 redirect), 只触发一次。
            if sid == "color_scheme_event_matcher_47_leaf":
                resolved.extend(resolve_color_scheme(data, funcs))
        elif strategy == "write_abs":
            # 绝对文件偏移写入(用于 .text cave leaf/跳转注入, 无稳定锚点):
            # offset=绝对fo, original=应用前字节(默认全零填充=full CC), patched=目标字节。
            # 幂等: current in (original, patched) 都接受 -> apply 前后/re-apply 稳定。
            off = cfg["offset"]
            off = int(off, 0) if isinstance(off, str) else int(off)
            patch = bytes.fromhex(cfg["patched"])
            orig = bytes.fromhex(cfg["original"]) if cfg.get("original") else bytes(len(patch))
            cur = bytes(data[off : off + len(patch)])
            if cur != orig and cur != patch:
                raise PatchError(
                    f"[{sid}] 绝对偏移字节漂移@{hex(off)}: 期望 {orig.hex()} 或 {patch.hex()}, 实际 {cur.hex()}"
                )
            resolved.append((cfg, off, patch))
        else:
            raise PatchError(f"[{sid}] 未知策略: {strategy}")
    if check_shapes:
        unknown = unreviewed_shapes(data, resolved)
        if unknown:
            raise PatchError(
                f"这些站点的 stock 形状还没复核(win/{SHAPES_PATH.name} 里没有): {', '.join(unknown)}; "
                f"看过字节后跑 --accept-shapes 记录"
            )
    return resolved
