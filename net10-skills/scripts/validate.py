#!/usr/bin/env python3
"""Validate the net10 skill tree (no network, stdlib only).

Checks every plugins/*/skills/*/SKILL.md against the Agent Skills rules
(https://agentskills.io/specification) plus the tree's own rules:
  - frontmatter has `name` and `description`; name == directory name,
    lowercase letters/digits/hyphens, <= 64 chars; description <= 1024 chars
  - skill names are unique across the whole tree (flat installs need this)
  - tree.json and the directories on disk list the same skills
  - local (our own) skills keep their relative markdown links inside the skill
  - SKILL.md bodies stay under the 500-line budget
Exit code 1 on any error. Warnings do not fail the run.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import NAME_RE, PLUGINS_DIR, ROOT, iter_tree_skills, load_tree, parse_frontmatter  # noqa: E402

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)#\s]+)(?:#[^)]*)?\)")


def main() -> int:
    tree = load_tree()
    errors: list[str] = []
    warnings: list[str] = []

    listed: dict[Path, dict] = {}
    for _, domain, entry in iter_tree_skills(tree):
        path = PLUGINS_DIR / domain["plugin"] / "skills" / entry["name"]
        if path in listed:
            errors.append(f"tree.json lists {entry['name']} twice in {domain['plugin']}")
        listed[path] = entry
        if entry["origin"] != "local" and entry["origin"] not in tree["sources"]:
            errors.append(f"{entry['name']}: unknown origin '{entry['origin']}'")

    on_disk = {p.parent for p in PLUGINS_DIR.glob("*/skills/*/SKILL.md")}
    for p in sorted(on_disk - set(listed)):
        errors.append(f"{p.relative_to(ROOT)} exists but is not in tree.json")
    for p in sorted(set(listed) - on_disk):
        errors.append(f"{p.relative_to(ROOT)} is in tree.json but has no SKILL.md (run scripts/sync.py)")

    seen: dict[str, Path] = {}
    for path in sorted(on_disk):
        rel = path.relative_to(ROOT)
        text = (path / "SKILL.md").read_text(encoding="utf-8")
        try:
            fm = parse_frontmatter(text)
        except ValueError as exc:
            errors.append(f"{rel}: {exc}")
            continue
        name = fm.get("name", "")
        desc = fm.get("description", "")
        if not name:
            errors.append(f"{rel}: frontmatter has no name")
        elif name != path.name:
            errors.append(f"{rel}: name '{name}' does not match directory '{path.name}'")
        elif not NAME_RE.match(name) or len(name) > 64:
            errors.append(f"{rel}: invalid name '{name}'")
        if not desc:
            errors.append(f"{rel}: frontmatter has no description")
        elif len(desc) > 1024:
            errors.append(f"{rel}: description is {len(desc)} chars (max 1024)")
        if name in seen:
            errors.append(f"duplicate skill name '{name}': {rel} and {seen[name].relative_to(ROOT)}")
        seen[name] = path

        body_lines = text.count("\n")
        entry = listed.get(path, {})
        if entry.get("origin") == "local":
            if body_lines > 500:
                errors.append(f"{rel}: SKILL.md has {body_lines} lines (keep <= 500, move detail to references/)")
            for target in LINK_RE.findall(text):
                if "://" in target or target.startswith("mailto:"):
                    continue
                resolved = (path / target).resolve()
                if not resolved.exists():
                    errors.append(f"{rel}: broken link {target}")
                elif path.resolve() not in resolved.parents and resolved != path.resolve():
                    errors.append(f"{rel}: link {target} leaves the skill directory")
        elif body_lines > 500:
            warnings.append(f"{rel}: upstream SKILL.md has {body_lines} lines")

    for plugin in sorted({d["plugin"] for d in tree["domains"].values()}):
        manifest = PLUGINS_DIR / plugin / ".claude-plugin" / "plugin.json"
        if not manifest.exists():
            errors.append(f"plugins/{plugin}: missing .claude-plugin/plugin.json (run scripts/sync.py --manifests)")

    for w in warnings:
        print(f"warning: {w}")
    for e in errors:
        print(f"error: {e}")
    print(f"{len(seen)} skills in {len(tree['domains'])} domains, {len(errors)} error(s), {len(warnings)} warning(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
