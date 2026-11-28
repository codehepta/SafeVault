"""Shared helpers for the net10-skills tree scripts (stdlib only, Python 3.9+)."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TREE_FILE = ROOT / "tree.json"
PLUGINS_DIR = ROOT / "plugins"

NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")


def load_tree() -> dict:
    with TREE_FILE.open(encoding="utf-8") as fh:
        return json.load(fh)


def save_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    path.write_text(text, encoding="utf-8", newline="\n")


def skill_dir(domain_plugin: str, skill_name: str) -> Path:
    return PLUGINS_DIR / domain_plugin / "skills" / skill_name


def iter_tree_skills(tree: dict):
    """Yield (domain_key, domain, skill_entry) for every skill in tree.json."""
    for key, domain in tree["domains"].items():
        for entry in domain["skills"]:
            yield key, domain, entry


def parse_frontmatter(text: str) -> dict[str, str]:
    """Parse the YAML frontmatter subset used by SKILL.md files.

    Supports `key: value`, quoted values, and folded/literal block scalars
    (`>`, `>-`, `|`, `|-`). Nested mappings are kept as raw text.
    """
    if not text.startswith("---"):
        raise ValueError("missing frontmatter start '---'")
    lines = text.splitlines()
    try:
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
    except StopIteration as exc:
        raise ValueError("missing frontmatter end '---'") from exc

    result: dict[str, str] = {}
    i = 1
    while i < end:
        line = lines[i]
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", line)
        if not m:
            i += 1
            continue
        key, value = m.group(1), m.group(2).strip()
        if value in (">", ">-", ">+", "|", "|-", "|+"):
            block: list[str] = []
            i += 1
            while i < end and (lines[i].startswith((" ", "\t")) or not lines[i].strip()):
                block.append(lines[i].strip())
                i += 1
            if value.startswith(">"):
                value = " ".join(part for part in block if part)
            else:
                value = "\n".join(block).strip()
            result[key] = value
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        # nested mapping (e.g. metadata:) -> collect raw
        if value == "":
            block = []
            i += 1
            while i < end and lines[i].startswith((" ", "\t")):
                block.append(lines[i].strip())
                i += 1
            result[key] = "\n".join(block)
            continue
        result[key] = value
        i += 1
    return result
