---
name: visual-inspect
description: >-
  Isolate multi-image inspection and browser UI screenshot loops into disposable
  subagents. Use whenever inspecting 3+ local images, reviewing screenshot or
  design folders, or verifying UI in Chrome (`chrome-devtools`).
---

# Visual Inspection & Screenshot Isolation

Antigravity sends the full conversation payload—including every retained image
as base64 `inlineData`—on every turn. Keep process images out of the main
conversation by delegating multi-image work to short-lived subagents and
returning only structured text findings.

## 1. Routing

- **1–2 local images:** Read directly in the main conversation with `read_file`.
- **3+ local images or an image folder:** Delegate to built-in `research` via
  `invoke_subagent` (read-only, can `read_file` images, `1x` OAuth quota).
- **Browser UI checks / iterative CSS debugging (`chrome-devtools`):** Delegate
  to built-in `self` via `invoke_subagent` (inherits `chrome-devtools` MCP in a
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

## 3. Chrome DevTools Subagent Rules

- **Pass explicit URLs and reproduction steps:** Each MCP session has isolated
  browser/tab scope and cannot see tabs opened by the main conversation (closing
  its own tabs on exit).
- **Capture settings:** When configured per `mcp_config.example.json`,
  `take_screenshot` defaults to `webp`, quality `80`, max width `1536` (stock
  `chrome-devtools-mcp` defaults to `png`, in which case pass `format: "webp"`,
  `quality: 80` explicitly). Only override `format: "png"` when inspecting
  pixel-exact color banding, alpha transparency, or sub-pixel artifacts. Do
  **not** pass `filePath` on intermediate checks so temporary shots do not
  litter disk.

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
