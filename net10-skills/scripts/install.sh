#!/usr/bin/env bash
# Install the net10 skill tree into one or more coding agents on THIS machine.
#
#   bash scripts/install.sh                         # Claude Code, all domains, symlinks (git pull = update)
#   bash scripts/install.sh --agent all             # Claude Code + ~/.agents (Codex/Copilot/Gemini) + Copilot + Cursor
#   bash scripts/install.sh --domain core,web,data  # only some branches of the tree
#   bash scripts/install.sh --only local            # only our own .NET 10 knowledge skills
#   bash scripts/install.sh --project ~/src/MyApi   # copy into a repo (.claude/skills) so it travels with git
#   bash scripts/install.sh --uninstall             # remove everything this script installed
#   bash scripts/install.sh --list                  # print the tree and exit
#
# Options:
#   --agent  claude|agents|copilot|codex|cursor|all  (repeatable or comma-separated; default: claude)
#   --domain core,web,data,testing,build,diag,upgrade,ai,blazor,net11
#            (default: every non-optional domain; blazor and net11 are opt-in)
#   --only   local|upstream                         (default: both)
#   --mode   link|copy                              (default: link for user dirs, copy for --project)
#   --project DIR    install into DIR/.claude/skills, DIR/.agents/skills, ... instead of $HOME
#   --dest DIR       install into an explicit skills directory (overrides --agent)
#   --force          replace an existing skill directory that this script did not create
#   --dry-run        print what would happen
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INDEX="$ROOT/skills.index"
MARKER=".net10-skills"

agents=() domains="" only="" mode="" project="" dests=() force=0 dry=0 uninstall=0 list=0

die() { echo "error: $*" >&2; exit 1; }
run() { if [[ $dry -eq 1 ]]; then echo "  (dry-run) $*"; else "$@"; fi; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --agent) IFS=',' read -r -a more <<<"$2"; agents+=("${more[@]}"); shift 2 ;;
    --domain) domains="$2"; shift 2 ;;
    --only) only="$2"; shift 2 ;;
    --mode) mode="$2"; shift 2 ;;
    --project) project="$(cd "$2" && pwd)"; shift 2 ;;
    --dest) dests+=("$2"); shift 2 ;;
    --force) force=1; shift ;;
    --dry-run) dry=1; shift ;;
    --uninstall) uninstall=1; shift ;;
    --list) list=1; shift ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done

[[ -f "$INDEX" ]] || die "skills.index not found; run: python3 scripts/sync.py --manifests"
[[ ${#agents[@]} -eq 0 ]] && agents=(claude)
[[ " ${agents[*]} " == *" all "* ]] && agents=(claude agents copilot cursor)
[[ -z "$mode" ]] && { [[ -n "$project" ]] && mode=copy || mode=link; }
[[ "$mode" == link || "$mode" == copy ]] || die "--mode must be link or copy"

# Skills directory each agent reads. User level unless --project is given.
target_dir() {
  local agent="$1" base="${project:-$HOME}"
  case "$agent" in
    claude)
      if [[ -n "$project" ]]; then echo "$project/.claude/skills"
      else echo "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills"; fi ;;
    agents) echo "$base/.agents/skills" ;;          # Codex, Copilot CLI, Gemini CLI cross-agent location
    copilot)
      if [[ -n "$project" ]]; then echo "$project/.github/skills"
      else echo "$HOME/.copilot/skills"; fi ;;
    codex)
      if [[ -n "$project" ]]; then echo "$project/.agents/skills"
      else echo "${CODEX_HOME:-$HOME/.codex}/skills"; fi ;;
    cursor) echo "$base/.cursor/skills" ;;
    *) die "unknown agent '$agent'" ;;
  esac
}

if [[ ${#dests[@]} -eq 0 ]]; then
  for a in "${agents[@]}"; do dests+=("$(target_dir "$a")"); done
fi

# Read the index: domain<TAB>plugin<TAB>skill<TAB>origin
selected=()
while IFS=$'\t' read -r domain plugin skill origin install; do
  [[ -z "$domain" || "$domain" == \#* ]] && continue
  if [[ -n "$domains" && ",$domains," != *",$domain,"* ]]; then continue; fi
  if [[ -z "$domains" && "$install" == optional && $uninstall -eq 0 ]]; then continue; fi
  if [[ "$only" == local && "$origin" != local ]]; then continue; fi
  if [[ "$only" == upstream && "$origin" == local ]]; then continue; fi
  selected+=("$domain|$plugin|$skill|$origin")
done <"$INDEX"

if [[ $list -eq 1 ]]; then
  current=""
  for row in "${selected[@]}"; do
    IFS='|' read -r domain plugin skill origin <<<"$row"
    [[ "$domain" != "$current" ]] && { echo "$domain ($plugin)"; current="$domain"; }
    printf '  %-40s %s\n' "$skill" "$origin"
  done
  exit 0
fi

is_ours() {  # true if $1 was installed by this tree (symlink into it, or a copy with our marker)
  local p="$1"
  if [[ -L "$p" ]]; then [[ "$(readlink "$p")" == "$ROOT/plugins/"* ]]; return; fi
  [[ -f "$p/$MARKER" ]]
}

for dest in "${dests[@]}"; do
  echo "==> $dest"
  if [[ $uninstall -eq 1 ]]; then
    [[ -d "$dest" ]] || continue
    for p in "$dest"/*; do
      [[ -e "$p" || -L "$p" ]] || continue
      if is_ours "$p"; then run rm -rf "$p"; echo "  removed $(basename "$p")"; fi
    done
    continue
  fi
  run mkdir -p "$dest"
  installed=0 skipped=0
  for row in "${selected[@]}"; do
    IFS='|' read -r domain plugin skill origin <<<"$row"
    src="$ROOT/plugins/$plugin/skills/$skill"
    [[ -f "$src/SKILL.md" ]] || { echo "  missing $src (run python3 scripts/sync.py)"; continue; }
    target="$dest/$skill"
    if [[ -e "$target" || -L "$target" ]]; then
      if is_ours "$target" || [[ $force -eq 1 ]]; then
        run rm -rf "$target"
      else
        echo "  skip $skill: $target exists and was not installed by net10-skills (use --force)"
        skipped=$((skipped + 1)); continue
      fi
    fi
    if [[ "$mode" == link ]]; then
      run ln -s "$src" "$target"
    else
      run cp -R "$src" "$target"
      [[ $dry -eq 1 ]] || printf 'installed-from=%s\nversion=%s\n' "$src" \
        "$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$ROOT/tree.json" | head -1)" >"$target/$MARKER"
    fi
    installed=$((installed + 1))
  done
  echo "  $installed skill(s) installed ($mode), $skipped skipped"
done

if [[ $uninstall -eq 0 ]]; then
  echo
  echo "Done. Restart the agent (Claude Code: run /skills to check)."
  [[ "$mode" == link ]] && echo "Update later with: git -C \"$ROOT\" pull   (symlinks pick it up)"
  [[ "$mode" == copy ]] && echo "Update later with: git -C \"$ROOT\" pull && bash \"$ROOT/scripts/install.sh\" ...same options"
fi
