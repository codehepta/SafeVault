#!/usr/bin/env python3
"""Materialize the net10 skill tree from tree.json.

Usage (run from anywhere):
  python3 scripts/sync.py                 # vendor pinned upstream skills + regenerate manifests
  python3 scripts/sync.py --manifests     # only regenerate plugin/marketplace manifests (offline)
  python3 scripts/sync.py --check         # fail if vendored skills or manifests drifted (CI)
  python3 scripts/sync.py --bump          # move every source to its latest commit, re-vendor,
                                          # bump the tree version, list new upstream candidates
  python3 scripts/sync.py --bump microsoft

Upstream clones are cached in $NET10_SKILLS_CACHE (default ~/.cache/net10-skills).
"""
from __future__ import annotations

import argparse
import filecmp
import fnmatch
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import PLUGINS_DIR, ROOT, TREE_FILE, iter_tree_skills, load_tree, save_json  # noqa: E402

CACHE = Path(os.environ.get("NET10_SKILLS_CACHE", Path.home() / ".cache" / "net10-skills"))


def git(*args: str, cwd: Path | None = None, capture: bool = False) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    return proc.stdout.strip() if capture else ""


def needed_paths(tree: dict) -> dict[str, list[str]]:
    paths: dict[str, list[str]] = {}
    for _, _, entry in iter_tree_skills(tree):
        if entry["origin"] != "local":
            paths.setdefault(entry["origin"], []).append(entry["path"])
    for name, src in tree["sources"].items():
        for pattern in src.get("scan", []):
            paths.setdefault(name, []).append(pattern.split("*")[0].rstrip("/") or ".")
    return paths


def checkout(name: str, src: dict, commit: str, sparse: list[str]) -> Path:
    repo = CACHE / name
    if not (repo / ".git").exists():
        repo.parent.mkdir(parents=True, exist_ok=True)
        print(f"  clone {src['repo']}")
        git("clone", "--quiet", "--filter=blob:none", "--no-checkout", src["repo"], str(repo))
    git("sparse-checkout", "set", "--cone", *sorted(set(sparse)), cwd=repo)
    try:
        git("cat-file", "-e", f"{commit}^{{commit}}", cwd=repo)
    except subprocess.CalledProcessError:
        git("fetch", "--quiet", "origin", commit, cwd=repo)
    git("checkout", "--quiet", "--force", "--detach", commit, cwd=repo)
    return repo


def latest_commit(name: str, src: dict) -> str:
    repo = CACHE / name
    if not (repo / ".git").exists():
        out = git("ls-remote", src["repo"], "HEAD", capture=True)
        return out.split()[0]
    git("fetch", "--quiet", "origin", "HEAD", cwd=repo)
    return git("rev-parse", "FETCH_HEAD", cwd=repo, capture=True)


def dirs_equal(a: Path, b: Path) -> bool:
    cmp = filecmp.dircmp(a, b, ignore=[".git"])
    if cmp.left_only or cmp.right_only or cmp.diff_files or cmp.funny_files:
        return False
    # shallow=False: compare contents, not stat signatures
    _, mismatch, errors = filecmp.cmpfiles(a, b, cmp.common_files, shallow=False)
    if mismatch or errors:
        return False
    return all(dirs_equal(a / d, b / d) for d in cmp.common_dirs)


def vendor(tree: dict, check: bool) -> list[str]:
    """Copy (or verify) every vendored skill. Returns a list of problems/changes."""
    report: list[str] = []
    sparse = needed_paths(tree)
    repos: dict[str, Path] = {}
    for name in sparse:
        src = tree["sources"][name]
        print(f"source {name} @ {src['commit'][:12]}")
        repos[name] = checkout(name, src, src["commit"], sparse[name])

    wanted: set[Path] = set()
    for _, domain, entry in iter_tree_skills(tree):
        dest = PLUGINS_DIR / domain["plugin"] / "skills" / entry["name"]
        wanted.add(dest)
        if entry["origin"] == "local":
            if not (dest / "SKILL.md").exists():
                report.append(f"missing local skill {dest.relative_to(ROOT)}")
            continue
        origin = repos[entry["origin"]] / entry["path"]
        if not (origin / "SKILL.md").exists():
            report.append(f"upstream skill not found: {entry['origin']}:{entry['path']}")
            continue
        same = dest.exists() and dirs_equal(origin, dest)
        if check:
            if not same:
                report.append(f"drift: {dest.relative_to(ROOT)} differs from {entry['origin']}:{entry['path']}")
            continue
        if not same:
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(origin, dest, ignore=shutil.ignore_patterns(".git"))
            report.append(f"updated {dest.relative_to(ROOT)}")

    # anything under plugins/*/skills/* that tree.json does not list is stale
    for skills_root in PLUGINS_DIR.glob("*/skills"):
        for child in skills_root.iterdir():
            if child.is_dir() and child not in wanted:
                if check:
                    report.append(f"untracked skill dir {child.relative_to(ROOT)} (add it to tree.json)")
                else:
                    shutil.rmtree(child)
                    report.append(f"removed stale {child.relative_to(ROOT)}")
    return report


def candidates(tree: dict) -> list[str]:
    """Upstream skills matching a source's `scan` globs that the tree does not include or exclude."""
    used = {(e["origin"], e["path"]) for _, _, e in iter_tree_skills(tree) if e["origin"] != "local"}
    excluded = {(x["origin"], x["path"]) for x in tree.get("excluded", [])}
    out = []
    for name, src in tree["sources"].items():
        repo = CACHE / name
        for pattern in src.get("scan", []):
            for skill_md in sorted(repo.glob(f"{pattern}/SKILL.md")):
                rel = skill_md.parent.relative_to(repo).as_posix()
                if fnmatch.fnmatch(rel, pattern) and (name, rel) not in used | excluded:
                    out.append(f"{name}:{rel}")
    return out


def plugin_manifests(tree: dict) -> dict[Path, dict]:
    files: dict[Path, dict] = {}
    meta = tree["marketplace"]
    version = tree["version"]
    for key, domain in tree["domains"].items():
        pdir = PLUGINS_DIR / domain["plugin"]
        base = {
            "name": domain["plugin"],
            "version": version,
            "description": domain["description"],
        }
        claude = {
            **base,
            "author": {"name": meta["owner"]},
            "license": "MIT",
            "keywords": ["dotnet", "net10", "csharp", key],
            "skills": ["./skills/"],
        }
        copilot = {**base, "skills": ["./skills/"]}
        if "lsp" in domain:
            claude["lspServers"] = "./.lsp.json"
            copilot["lspServers"] = "./lsp.json"
            files[pdir / ".lsp.json"] = domain["lsp"]["claude"]
            files[pdir / "lsp.json"] = domain["lsp"]["copilot"]
        if "mcpServers" in domain:
            claude["mcpServers"] = domain["mcpServers"]
            copilot["mcpServers"] = domain["mcpServers"]
        files[pdir / ".claude-plugin" / "plugin.json"] = claude
        files[pdir / ".codex-plugin" / "plugin.json"] = {**base, "skills": ["./skills/"]}
        files[pdir / "plugin.json"] = copilot

    entries = [
        {"name": d["plugin"], "source": f"./plugins/{d['plugin']}", "description": d["description"]}
        for d in tree["domains"].values()
    ]
    owner = {"name": meta["owner"]}
    files[ROOT / ".claude-plugin" / "marketplace.json"] = {
        "name": meta["name"],
        "owner": owner,
        "metadata": {"description": meta["description"], "version": version},
        "plugins": entries,
    }
    files[ROOT / ".github" / "plugin" / "marketplace.json"] = {
        "name": meta["name"], "owner": owner, "plugins": entries,
    }
    files[ROOT / ".cursor-plugin" / "marketplace.json"] = {
        "name": meta["name"], "owner": owner,
        "metadata": {"description": meta["description"]}, "plugins": entries,
    }
    files[ROOT / ".agents" / "plugins" / "marketplace.json"] = {
        "name": meta["name"], "owner": owner,
        "interface": {"displayName": meta["displayName"]}, "plugins": entries,
    }
    # Plain-text index read by install.sh / install.ps1 (no JSON parser needed there).
    rows = ["# domain\tplugin\tskill\torigin\tinstall  (generated by scripts/sync.py, do not edit)"]
    for key, domain, entry in iter_tree_skills(tree):
        install = "optional" if domain.get("optional") else "default"
        rows.append(f"{key}\t{domain['plugin']}\t{entry['name']}\t{entry['origin']}\t{install}")
    files[ROOT / "skills.index"] = "\n".join(rows) + "\n"
    return files


def write_manifests(tree: dict, check: bool) -> list[str]:
    import json

    report = []
    for path, data in plugin_manifests(tree).items():
        text = data if isinstance(data, str) else json.dumps(data, indent=2, ensure_ascii=False) + "\n"
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != text:
            if check:
                report.append(f"stale manifest {path.relative_to(ROOT)} (run scripts/sync.py --manifests)")
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8", newline="\n")
                report.append(f"wrote {path.relative_to(ROOT)}")
    return report


def bump_version(version: str) -> str:
    major, minor, patch = (int(x) for x in version.split("."))
    return f"{major}.{minor}.{patch + 1}"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="verify only, change nothing")
    ap.add_argument("--manifests", action="store_true", help="regenerate manifests only (no network)")
    ap.add_argument("--bump", nargs="*", metavar="SOURCE", help="move sources to their latest commit")
    args = ap.parse_args()

    tree = load_tree()
    report: list[str] = []

    if args.bump is not None:
        names = args.bump or list(tree["sources"])
        for name in names:
            src = tree["sources"][name]
            new = latest_commit(name, src)
            if new != src["commit"]:
                print(f"bump {name}: {src['commit'][:12]} -> {new[:12]}")
                src["commit"] = new
        save_json(TREE_FILE, tree)

    if not args.manifests:
        report += vendor(tree, check=args.check)

    if args.bump is not None and any(r.startswith(("updated", "removed")) for r in report):
        tree["version"] = bump_version(tree["version"])
        save_json(TREE_FILE, tree)
        print(f"tree version -> {tree['version']}")

    report += write_manifests(tree, check=args.check)

    for line in report:
        print(f"  {line}")
    if args.bump is not None:
        new = candidates(tree)
        if new:
            print("\nNew upstream skills not yet in tree.json (add to a domain or to 'excluded'):")
            for c in new:
                print(f"  + {c}")

    if args.check and report:
        print(f"\n{len(report)} problem(s) found")
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
