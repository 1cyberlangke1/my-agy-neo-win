"""Sync agy-neo Windows-adapted skills and hooks into ~/.gemini/config/.

Mirrors upstream agy_patch.ops._sync_skills_and_hooks() but:
- source = win/skills/ and win/hooks/ (Windows-adapted copies, not upstream macOS)
- target = ~/.gemini/config/skills/ and ~/.gemini/config/hooks.json
- never symlink (ReadFileTool EvalSymlinks would break); atomic copy on content/mode diff
- merge named hook specs into hooks.json without clobbering user hooks (e.g. post-compact-rehydrate)
"""

from __future__ import annotations

import json
import pathlib
import shutil

_PKG = pathlib.Path(__file__).resolve().parent
_WIN = _PKG.parent
_HOME = pathlib.Path.home()

SKILLS_SOURCE = _WIN / "skills"
SKILLS_TARGET = _HOME / ".gemini/config/skills"
HOOKS_SOURCE = _WIN / "hooks/hooks.json"
HOOKS_TARGET = _HOME / ".gemini/config/hooks.json"
SCRIPTS_SOURCE = _WIN / "hooks/scripts"
SCRIPTS_TARGET = _HOME / ".gemini/config/scripts"
HOOK_SCRIPT_NAME = "audio_read_guard_win.sh"


def _sync_file_atomic(src: pathlib.Path, dst: pathlib.Path) -> bool:
    """Copy src->dst atomically when content or mode differs; return True if changed."""
    if not src.exists():
        return False
    src_bytes = src.read_bytes()
    src_mode = src.stat().st_mode & 0o777
    if not dst.is_symlink() and dst.exists():
        if dst.read_bytes() == src_bytes and (dst.stat().st_mode & 0o777) == src_mode:
            return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_symlink():
        dst.unlink()
    tmp = dst.with_name(f".{dst.name}.tmp")
    shutil.copy2(src, tmp)
    tmp.replace(dst)
    print(f"[sync] {src} -> {dst}")
    return True


def ensure_hooks_json() -> None:
    """Merge our named hook specs into ~/.gemini/config/hooks.json, preserving user hooks."""
    if not HOOKS_SOURCE.exists():
        return
    desired = json.loads(HOOKS_SOURCE.read_text(encoding="utf-8"))
    HOOKS_TARGET.parent.mkdir(parents=True, exist_ok=True)
    if not HOOKS_TARGET.exists() and not HOOKS_TARGET.is_symlink():
        tmp = HOOKS_TARGET.with_name(".hooks.json.tmp")
        tmp.write_text(json.dumps(desired, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp.replace(HOOKS_TARGET)
        print(f"[hook] installed {HOOKS_SOURCE} -> {HOOKS_TARGET}")
        return
    try:
        existing = json.loads(HOOKS_TARGET.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[warn] skip {HOOKS_TARGET}: bad JSON ({exc})")
        return
    if not isinstance(existing, dict):
        print(f"[warn] skip {HOOKS_TARGET}: non-map schema")
        return
    merged = dict(existing)
    changed = HOOKS_TARGET.is_symlink()
    for name, spec in desired.items():
        new_spec = dict(spec)
        prev = existing.get(name)
        if isinstance(prev, dict) and prev.get("enabled") is False:
            new_spec["enabled"] = False
        if merged.get(name) != new_spec:
            merged[name] = new_spec
            changed = True
    if not changed:
        return
    if HOOKS_TARGET.is_symlink():
        HOOKS_TARGET.unlink()
    tmp = HOOKS_TARGET.with_name(".hooks.json.tmp")
    tmp.write_text(json.dumps(merged, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(HOOKS_TARGET)
    print(f"[hook] merged {', '.join(desired)} into {HOOKS_TARGET}")


def sync_skills_hooks() -> None:
    """Entry point: sync Windows-adapted skills, hook script and hooks.json."""
    n = 0
    if SKILLS_SOURCE.is_dir():
        for skill in sorted(p for p in SKILLS_SOURCE.iterdir() if p.is_dir() and (p / "SKILL.md").is_file()):
            n += _sync_file_atomic(skill / "SKILL.md", SKILLS_TARGET / skill.name / "SKILL.md")
    if SCRIPTS_SOURCE.is_dir():
        for script in sorted(p for p in SCRIPTS_SOURCE.iterdir() if p.is_file()):
            n += _sync_file_atomic(script, SCRIPTS_TARGET / script.name)
    ensure_hooks_json()
    print(f"[sync_extra] done ({n} files synced)")
