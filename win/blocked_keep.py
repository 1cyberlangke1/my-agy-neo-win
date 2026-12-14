#!/usr/bin/env python3
"""agy 内容审查"防撤回"补丁。

语义:
    模型输出被内容审查拦截时, 官方行为是
    1) 把该次已流式输出的文本标记为 ERROR 步骤(界面不显示/不进上下文)
    2) 自动重试, 重新生成整段(内容还是被拦)
    本补丁让被拦的那次输出按正常(DONE)步骤保留, 且不重试。

补丁点(全部是等长/数据替换, 不写 cave、不追加段):
    A/B. core.plannerTerminalState 的错误返回: eax=ERROR(7)+错误 -> eax=DONE(3)+nil
    G.   core.resolveModelOutput 的 finishReason switch 跳转表:
         把"内容审查"分支的表项指向本函数自带的成功返回块,
         于是该次输出不再变成错误, 也不会触发重试。
    C.   core.posthooks.NewContentFilterCheckHook.func1 里
         "有可见输出就跳过提示"的那一跳(hasVisiblePlannerOutput 之后的 jne):
         改恒不跳 => 正文被保留时也追加一条 ⚠ 提示。
         提示只是本地 ERROR_MESSAGE 步骤, 不进上下文(见验证脚本)。

    跳转表是 .rdata 里的 9 个 8 字节绝对指针(case 0..8), 被 redirect 的
    case 会被改成指向成功返回块; 未列出的 case(正常结束/输出上限/函数调用格式)
    保持原样, 其它重试语义不变。

输入: agy.exe 路径 + 动作(patch/revert/probe)
输出: 每个站点的状态(是否已补丁)
预期: 幂等; probe 不改文件; revert 精确还原
"""
import argparse
import hashlib
import struct
import sys

import pe_backend

IMAGE_BASE = 0x140000000


def binary_key(data) -> str:
    """稳定标识: 文件长度 + 前 4KB 哈希(补丁点都不在前 4KB)

    input=PE 字节; output=字符串 key; 预期=patch 前后同 key, 供缓存原始跳转表指针。
    """
    return "%d:%s" % (len(data), hashlib.blake2b(bytes(data[:4096]), digest_size=8).hexdigest())

# 内容审查类 case(由 live mock 矩阵实测得出, 见 verify_blocked_keep_win.py)
REDIRECT_CASES = (4,)

# plannerTerminalState 错误返回: mov rbx,rax; mov eax,7  ->  xor ebx,ebx; mov eax,3; nop
PTS_STOCK = bytes.fromhex("4889c3b807000000")
PTS_PATCHED = bytes.fromhex("31dbb80300000090")

# 成功返回块: xor eax,eax; xor ebx,ebx; xor ecx,ecx; xor edi,edi; mov esi,ebx; leave; ret
SUCCESS_RET = bytes.fromhex("31c031db31c931ff89dec9c3")

# C. core 内容审查钩子: hasVisiblePlannerOutput 之后的 "有可见输出就跳过" 门控
CF_HOOK_SHORT = "posthooks.NewContentFilterCheckHook.func1"
CF_VISIBLE_SHORT = "posthooks.hasVisiblePlannerOutput"
CF_GATE_STOCK = bytes.fromhex("0f85a8000000")   # jne 0x2bafda5
CF_GATE_NOP = b"\x90" * 6                       # 恒不跳 => 追加 ⚠
CF_AFTER_CALL = b"\x84\xc0"                      # test al,al

# finishReason switch 的尾部: jmp qword ptr [rsi + rdx*8]
SWITCH_JMP = bytes.fromhex("ff24d6")


def load(path):
    return bytearray(open(path, "rb").read())


def func_range(data, secs, short):
    """按 Go 短名定位函数 [start_off, end_off)"""
    syms = pe_backend.locate_symbols_pe(data, {short})
    if short not in syms:
        raise SystemExit("找不到符号 %s" % short)
    return syms[short]


def find_switch_table(data, secs, lo, hi):
    """在函数体内找 jmp [rsi+rdx*8], 反推 switch 跳转表的 rva"""
    i = data.find(SWITCH_JMP, lo, hi)
    if i < 0:
        raise SystemExit("函数 0x%x..0x%x 内找不到 switch jmp" % (lo, hi))
    # 紧邻前面是 lea rsi,[rip+disp32]
    lea = i - 7
    if data[lea:lea + 2] not in (b"\x48\x8d", b"\x4c\x8d") or (data[lea + 2] & 0xC7) != 0x05:
        raise SystemExit("switch jmp 前不是 lea rip 表基址")
    disp = struct.unpack_from("<i", data, lea + 3)[0]
    insn_rva = pe_backend.file_off_to_rva(secs, lea) + 7
    return insn_rva + disp


def find_success_block(data, secs, lo, hi):
    """成功返回块在函数内的位置(rva)"""
    i = data.find(SUCCESS_RET, lo, hi)
    if i < 0:
        raise SystemExit("函数内找不到成功返回块")
    return pe_backend.file_off_to_rva(secs, i)


def table_offsets(data, secs, table_rva, count=9):
    """跳转表 9 个表项的文件偏移"""
    out = []
    for k in range(count):
        fo = pe_backend.rva_to_file_off(secs, table_rva + k * 8)
        if fo is None:
            raise SystemExit("跳转表第 %d 项越界" % k)
        out.append(fo)
    return out


def cf_gate_offset(data, secs):
    """定位 core 内容审查钩子里 hasVisiblePlannerOutput 之后的门控

    input=PE 字节 + 段表; output=门控指令的文件偏移;
    预期=函数内唯一, 且形如 call hasVisiblePlannerOutput; test al,al; jne。
    stock 与已补丁(6 个 NOP)两种形态都能认出, 以便幂等。
    """
    hook = pe_backend.locate_symbols_pe(data, {CF_HOOK_SHORT})
    vis = pe_backend.locate_symbols_pe(data, {CF_VISIBLE_SHORT})
    if CF_HOOK_SHORT not in hook:
        raise SystemExit("找不到符号 %s" % CF_HOOK_SHORT)
    if CF_VISIBLE_SHORT not in vis:
        raise SystemExit("找不到符号 %s" % CF_VISIBLE_SHORT)
    lo, hi = hook[CF_HOOK_SHORT]
    vis_rva = pe_backend.file_off_to_rva(secs, vis[CF_VISIBLE_SHORT][0])
    hits = []
    pos = lo
    while True:
        k = data.find(b"\xe8", pos, hi)
        if k < 0:
            break
        rel = struct.unpack_from("<i", data, k + 1)[0]
        if pe_backend.file_off_to_rva(secs, k) + 5 + rel == vis_rva:
            gate = k + 7
            if data[k + 5:k + 7] == CF_AFTER_CALL:
                cur = bytes(data[gate:gate + 6])
                if cur in (CF_GATE_STOCK, CF_GATE_NOP):
                    hits.append(gate)
        pos = k + 1
    if len(hits) != 1:
        raise SystemExit("命中 %d 处(期望1) %s" % (len(hits), [hex(x) for x in hits]))
    return hits[0]


def collect(data):
    """解析出全部补丁位置; 返回 dict"""
    secs = pe_backend.parse_pe_sections(data)
    pts_lo, pts_hi = func_range(data, secs, "core.plannerTerminalState")
    rmo_lo, rmo_hi = func_range(data, secs, "core.resolveModelOutput")
    table_rva = find_switch_table(data, secs, rmo_lo, rmo_hi)
    succ_rva = find_success_block(data, secs, rmo_lo, rmo_hi)
    return {
        "secs": secs,
        "pts": (pts_lo, pts_hi),
        "table": table_offsets(data, secs, table_rva),
        "success_va": IMAGE_BASE + succ_rva,
        "cf_gate": cf_gate_offset(data, secs),
    }


def probe(data, info):
    """返回 [(名称, 状态)]; 状态 ∈ stock/patched/unknown"""
    out = []
    lo, hi = info["pts"]
    cur = bytes(data[lo:hi])
    n_stock = cur.count(PTS_STOCK)
    n_patched = cur.count(PTS_PATCHED)
    st = "stock" if n_stock == 2 and n_patched == 0 else (
        "patched" if n_patched == 2 and n_stock == 0 else "unknown")
    out.append(("plannerTerminalState_error_returns", st))

    miss = []
    for k in REDIRECT_CASES:
        fo = info["table"][k]
        ptr = struct.unpack_from("<Q", data, fo)[0]
        miss.append(ptr != info["success_va"])
    if all(miss):
        st = "stock"
    elif not any(miss):
        st = "patched"
    else:
        st = "unknown"
    out.append(("resolveModelOutput_content_cases", st))

    g = info["cf_gate"]
    cur = bytes(data[g:g + 6])
    st = "stock" if cur == CF_GATE_STOCK else ("patched" if cur == CF_GATE_NOP else "unknown")
    out.append(("content_filter_warn_with_body", st))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["patch", "revert", "probe"])
    ap.add_argument("binary")
    a = ap.parse_args()

    data = load(a.binary)
    info = collect(data)

    if a.action == "probe":
        rows = probe(data, info)
        bad = sum(1 for _, st in rows if st == "unknown")
        for name, st in rows:
            print("%-42s %s" % (name, st))
        print("probe: %d/%d ok" % (len(rows) - bad, len(rows)))
        return 1 if bad else 0

    changed = 0
    lo, hi = info["pts"]
    key = binary_key(data)
    cache = pe_backend._load_cache()
    saved = cache.get("blocked_keep", {}).get(key, {})
    if a.action == "patch":
        body = bytes(data[lo:hi])
        if body.count(PTS_STOCK) == 2:
            data[lo:hi] = body.replace(PTS_STOCK, PTS_PATCHED)
            changed += 2
        for k in REDIRECT_CASES:
            fo = info["table"][k]
            ptr = struct.unpack_from("<Q", data, fo)[0]
            if ptr == info["success_va"]:
                continue
            # 记住原始指针, 供 revert 精确还原
            saved[str(k)] = ptr
            struct.pack_into("<Q", data, fo, info["success_va"])
            changed += 1
        cache.setdefault("blocked_keep", {})[key] = saved
        pe_backend._save_cache(cache)
        g = info["cf_gate"]
        if bytes(data[g:g + 6]) == CF_GATE_STOCK:
            data[g:g + 6] = CF_GATE_NOP
            changed += 1
        target = "patched"
    else:  # revert
        body = bytes(data[lo:hi])
        if body.count(PTS_PATCHED) == 2:
            data[lo:hi] = body.replace(PTS_PATCHED, PTS_STOCK)
            changed += 2
        for k in REDIRECT_CASES:
            fo = info["table"][k]
            if struct.unpack_from("<Q", data, fo)[0] != info["success_va"]:
                continue
            orig = saved.get(str(k))
            if orig is None:
                raise SystemExit("跳转表 case %d 缺原始指针记录, 请用 stock 副本还原" % k)
            struct.pack_into("<Q", data, fo, orig)
            changed += 1
        g = info["cf_gate"]
        if bytes(data[g:g + 6]) == CF_GATE_NOP:
            data[g:g + 6] = CF_GATE_STOCK
            changed += 1
        target = "stock"

    if changed:
        open(a.binary, "wb").write(data)
    after = probe(data, collect(data))
    good = all(st == target for _, st in after)
    print("%s: changed=%d sites=%d all_%s=%s" % (a.action, changed, len(after), target, good))
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
