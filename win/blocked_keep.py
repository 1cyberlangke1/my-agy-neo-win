#!/usr/bin/env python3
"""agy v1.5.20 内容安全拦截"防撤回"补丁。

语义:
    模型输出被 Gemini 内容安全过滤(PROHIBITED_CONTENT)时, 官方行为是
    1) 把该次已流式输出的文本标记为 ERROR 步骤(界面不显示/不进上下文)
    2) 自动重试最多 4 次, 每次同样被拦, 最终整轮报错
    本补丁让该次输出按正常(DONE)步骤保留, 且不重试。

补丁点(三处, 均为等长替换):
    A/B. core.plannerTerminalState 错误分支: 返回 ERROR(7)+错误 -> 返回 DONE(3)+nil
    G.   core.resolveModelOutput 内容安全分支: 跳重试尾 -> 跳成功返回

边界(刻意不做):
    * 不改 Gemini 自己的提示文案(那句 "response was blocked by content safety filters"
      保持原样, 就存在步骤的 error 字段里; TUI 不渲染该字段, 所以界面上只看到正文)。
    * 不往正文追加任何标记(tag/短标签)。试过两种做法: 就地等长替换 error 文案 +
      在正文末尾拼标签, 结论都是"要么看不见, 要么出现两份提示", 且需要在 .text 里
      找洞写 cave, 维护成本高, 故不采用。
    * 其它重试(网络/限流等)一律不动。

输入: agy.exe 路径 + 动作(patch/revert/probe)
输出: 每个站点的原/补丁字节与状态
预期: 幂等; probe 不改文件; revert 精确还原
"""
import argparse
import sys

SIZE_V1520 = 246658560

# (名称, file_off, stock_bytes, patched_bytes)
SITES = [
    ("plannerTerminalState_err1", 0x1A6ACE5, "4889c3b807000000", "31dbb80300000090"),
    ("plannerTerminalState_err2", 0x1A6AD46, "4889c3b807000000", "31dbb80300000090"),
    ("resolveModelOutput_blocked", 0x1A62860, "e9a1000000", "e9aaffffff"),
]


def load(path: str) -> bytearray:
    data = bytearray(open(path, "rb").read())
    if len(data) != SIZE_V1520:
        raise SystemExit("不支持的文件大小 %d (只支持 agy v1.5.20 = %d)" % (len(data), SIZE_V1520))
    return data


def probe(data: bytearray) -> list[tuple[str, str, bytes]]:
    """返回 [(名称, 状态, 当前字节)]; 状态 ∈ stock/patched/unknown。"""
    out = []
    for name, fo, stock, patched in SITES:
        cur = bytes(data[fo:fo + len(bytes.fromhex(stock))])
        if cur == bytes.fromhex(stock):
            st = "stock"
        elif cur == bytes.fromhex(patched):
            st = "patched"
        else:
            st = "unknown"
        out.append((name, st, cur))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["patch", "revert", "probe"])
    ap.add_argument("binary")
    a = ap.parse_args()

    data = load(a.binary)
    states = probe(data)

    if a.action == "probe":
        bad = 0
        for name, st, cur in states:
            print("%-30s %-8s %s" % (name, st, cur.hex()))
            if st == "unknown":
                bad += 1
        print("probe: %d/%d ok" % (len(SITES) - bad, len(SITES)))
        return 1 if bad else 0

    changed = 0
    for name, fo, stock, patched in SITES:
        s_b, p_b = bytes.fromhex(stock), bytes.fromhex(patched)
        cur = bytes(data[fo:fo + len(s_b)])
        if a.action == "patch":
            if cur == s_b:
                data[fo:fo + len(p_b)] = p_b
                changed += 1
            elif cur != p_b:
                raise SystemExit("站点 %s 字节既非 stock 也非 patched: %s" % (name, cur.hex()))
        else:  # revert
            if cur == p_b:
                data[fo:fo + len(s_b)] = s_b
                changed += 1
            elif cur != s_b:
                raise SystemExit("站点 %s 字节既非 stock 也非 patched: %s" % (name, cur.hex()))

    if changed:
        open(a.binary, "wb").write(data)
    after = probe(data)
    ok = all(st != "unknown" for _, st, _ in after)
    target = "patched" if a.action == "patch" else "stock"
    good = all(st == target for _, st, _ in after)
    print("%s: changed=%d sites=%d all_%s=%s" % (a.action, changed, len(SITES), target, good))
    return 0 if (ok and good) else 1


if __name__ == "__main__":
    sys.exit(main())
