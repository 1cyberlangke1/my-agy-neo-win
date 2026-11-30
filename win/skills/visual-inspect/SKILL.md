---
name: visual-inspect
description: >-
  Isolate multi-image inspection and browser UI screenshot loops into disposable
  subagents. Use whenever inspecting 3+ local images, reviewing screenshot or
  design folders, or verifying UI in a browser.
---

# Visual Inspection & Screenshot Isolation (Windows port)

Antigravity sends the full conversation payload—including every retained image
as base64 `inlineData`—on every turn. Keep process images out of the main
conversation by delegating multi-image work to short-lived subagents and
returning only structured text findings.

Windows note: this machine's MCP config (`~/.gemini/config/mcp_config.json`)
uses `playwright` (`@playwright/mcp@latest`) for browser automation, plus
`notebooks`/`visualization`/`context7`/`consult_gemini`. The upstream
`chrome-devtools-mcp` example is not installed; use `playwright` for browser UI
checks. The quota/subagent rules below are unchanged from upstream.

## 1. Routing

- **1–2 local images:** Read directly in the main conversation with `read_file`.
- **3+ local images or an image folder:** Delegate to built-in `research` via
  `invoke_subagent` (read-only, can `read_file` images, `1x` OAuth quota).
- **Browser UI checks / iterative CSS debugging (playwright MCP):** Delegate
  to built-in `self` via `invoke_subagent` (inherits the playwright MCP in a
  fresh context window, `1x` OAuth quota). Either offload each verification pass
  or hand off the whole edit-screenshot-fix loop so intermediate screenshots stay
  in the subagent trajectory.
- **Large multi-page / multi-breakpoint sweeps (4+ parallel batches or 15+ pages):**
  For 2–4 batches (~30–50 images), launch parallel `invoke_subagent` calls in a
  single turn; for larger staged sweeps, read the `run-workflow` skill and fan
  out `self` workers via `run_workflow`.
- **Never create a disk `agent.md`** for visual inspection—disk custom agents
  incur a `4x` OAuth quota multiplier under OAuth.
- **One-shot only—never reuse a visual subagent:** Override the default habit of
  continuing an existing subagent via `send_message`. Once a visual subagent
  returns its report, treat it as disposable and launch a **fresh** subagent for
  the next batch or verification round so old screenshots are discarded rather
  than re-uploaded.

## 2. Batching & Model Selection

- **Soft batch guideline (~10–15 images per subagent):** Keep tightly related
  screenshots together in one subagent when cross-comparison matters. Once a
  batch exceeds ~15 images (or involves many iterative capture rounds), split
  into parallel subagents.
- **Model choice:**
  - `Model: "flash"` (or `Gemini 4 Hydrogen (High)` with `agy-neo`) for fast
    OCR, error spotting, and layout smoke checks.
  - `Model: "inherit"` or `Model: "pro"` (or `Gemini 4 Neon (High)` /
    `Gemini 4 Carbon (High)` with `agy-neo`) for visual design critique,
    typography, spacing, and subtle UI regressions.

## 3. Browser MCP Subagent Rules

- **Pass explicit URLs and reproduction steps:** Each MCP session has isolated
  browser/tab scope and cannot see tabs opened by the main conversation (closing
  its own tabs on exit).
- **Capture settings:** With the `playwright` MCP installed here, take screenshots
  in `webp` at quality `80` where the tool allows. Only override to `png` when
  inspecting pixel-exact color banding, alpha transparency, or sub-pixel artifacts.
  Avoid passing a `filePath` on intermediate checks so temporary shots do not
  litter disk. If `chrome-devtools-mcp` is later configured per
  `mcp_config.example.json`, its WebP defaults (quality 80, max width 1536) apply.
- **Screenshots stay in the subagent trajectory:** Do not ask the subagent to
  return raw screenshot files into the main conversation.

## 4. Return Contract & Main-Thread Hygiene

Instruct every visual subagent to return a compact structured text report:
- Target (`file path` or `route/viewport`) and `pass` / `fail` status.
- Concrete visual findings (exact text, layout/alignment offset, CSS selector or
  element `uid`, and proposed fix).
- Include at most one final screenshot file path only if the user explicitly
  needs visual sign-off.

After the subagent replies, act on its text report—**do not `read_file` the
subagent's intermediate screenshots back into the main conversation.** If the
main conversation itself has accumulated many images, suggest `/compact` once
the visual phase finishes.
