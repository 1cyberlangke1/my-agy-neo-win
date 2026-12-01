# `templates/v1.5.21/`: The Whole `agy` v1.5.21 CLI System Prompt

The CLI system prompt, section by section, in the order the model receives it (`agy v1.5.21`). Google's text is not in this repo: `python3 capture_prompt.py --binary ~/.local/bin/agy-bin.v1.5.21.orig` writes the rendered prompt, the tool schemas and every template to `stock/` here, which git ignores. [`system_prompts/`](./system_prompts/) holds only the templates we change, which `patch_agy.py --apply` writes into the binary. `patch_agy.py` uses this directory only for a binary that reports `v1.5.21`.

| # | Section | Source | Status | Chars sent (stock → now) |
| ---: | :--- | :--- | :--- | ---: |
| 1 | `identity` | `identity.tmpl` | Google's, unchanged | 272 |
| 2 | `artifacts` | [`artifacts.tmpl`](./system_prompts/artifacts.tmpl) | **Removed** (empty file) | 3,684 → 0 |
| 3 | `conversation_transcript` | `conversation_transcript.tmpl` | Google's, unchanged (`LINT.IfChange` comments added; 0 rendered diff) | 441 |
| 4 | `guidelines` | [`guidelines.tmpl`](./system_prompts/guidelines.tmpl) | **Removed** (empty file) | 1,067 → 0 |
| 5 | `work_efficiently` | Go (`mixins.(*WorkEfficientlySection)`) | **Removed** (binary `work-efficiently` group; suppressed in OAuth & Gateway even when `AGY_CLI_WORK_EFFICIENTLY=true`) | 0 / 949 → 0 |
| 6 | `communication_style` | [`communication_style.tmpl`](./system_prompts/communication_style.tmpl) | **Rewritten** | 462 → 123 |
| 7 | `slash_commands` | [`slash_commands.tmpl`](./system_prompts/slash_commands.tmpl) | **Removed** (empty file) | 1,492 → 0 |
| 8 | `messaging` | Go | read-only | 851 |
| 9 | `mcp_servers` | Go + your MCP config | read-only | 810 |
| 10 | `subagents` | Go + agent config | read-only | 2,042 |
| 11 | `skills` | [`skills.tmpl`](./system_prompts/skills.tmpl) + skill list | **Rewritten** (omits the SKILL.md lecture and `agy-customizations` / `antigravity-guide`; keeps `conversations`, `run-workflow`, `swarm_monitor`, `swarm_pane`, and user skills) | 4,687 → 2,831 |
| 12 | `user_rules` | Go + your `AGENTS.md` | read-only | 1,774 |
| 13 | `cli_overrides` | Go (new in `v1.5.21`: forbids `sidecar://` links and desktop UI references) | read-only | 338 |
| 14 | `user_information` | Go + session | read-only | 424 |
| | **Total** | | **13–14 sections → 10 sections** | **18,761 (19,750 w/ `work_efficiently`) → 10,233** |

Upstream `v1.5.21` leaves all 5 overridden templates byte-for-byte identical to `v1.5.20` (only `conversation_transcript.tmpl` adds Go template `LINT.IfChange`/`LINT.ThenChange` comments with zero rendered change), adds a Go-generated `<cli_overrides>` section (`338` chars; `+372` chars with XML tags), and keeps stock `tools.json` unchanged (`26,567` chars across 18 tools; `27,345` chars with `subagent-models` applied). The `skills` column above reflects the 3 user skills installed in `~/.gemini/config/skills/` (`audio-inspect`, `visual-inspect`, `vivid-writing`, `+978` chars vs. the `v1.5.20` baseline capture). Our binary `work-efficiently` group (`mixins.(*WorkEfficientlySection).ShouldInclude` → `false`, `prehooks.newWorkEfficientlyReminderHook.func1` → `(nil, nil)`) suppresses both `<work_efficiently>` and the single-tool-turn reminder hook unconditionally across all auth modes and env settings.

`ephemeral_message`, `function_call`, `persistent_context`, `test_funcmap` and `helpers/async_termination_rule` are system prompt templates the CLI never renders; they stay Google's.

## Editing

1. Edit a file in `system_prompts/`. Keep every `{{ }}` action: they are Go `text/template` code that `agy` runs each turn, and the text must fit the original slot (`patch_agy.py` reports the limit).
2. Add or update its `reason` in [`prompt_overrides.json`](./prompt_overrides.json), with the `stock_sha256` of Google's original: `python3 prompt_templates.py <name> --digest --binary ~/.local/bin/agy-bin.v1.5.21.orig`.
3. `python3 patch_agy.py --apply`, then `python3 capture_prompt.py` to see the prompt the model now receives (`.cache/system-prompt/v<ver>/PROMPT.md`; diff it against `stock/PROMPT.md`).

An empty file removes its section; deleting the file and its entry restores Google's. Patching from the clean backup stops unless each changed template's original in the binary still has its `stock_sha256`, and unless every changed file has a `reason`.

After an `agy` upgrade there is no `templates/v<new>/`, so patching stops. `python3 probe_agy.py rehearse` creates it when Google's originals under our changes are unchanged, and otherwise dumps them to `stock/` for review. Diff the old and new `stock/PROMPT.md` as well: an experiment's default can change what the same templates render.
