#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="all"
REPO=""
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help)
      echo "Usage: $0 --target <agy|claude|gemini|codex|opencode|cursor|git-hook|path|all> [--repo <path>] [--dry-run]"
      exit 0 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
SRC_BIN="$ROOT/bin/secopt-linux-amd64"
if [ "$OS" = "darwin" ] && [ "$ARCH" = "arm64" ]; then
  SRC_BIN="$ROOT/bin/secopt-darwin-arm64"
fi

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

install_plugin_dir() {
  local dest="$1"
  local patch_agy_hooks="${2:-0}"
  echo "Installing Secopt - Security Optimizer -> $dest"
  run_cmd mkdir -p "$dest/bin" "$dest/rules" "$dest/skills/security-optimize/references" "$dest/.claude-plugin" "$dest/hooks"
  run_cmd cp "$ROOT/plugin.json" "$ROOT/hooks.json" "$ROOT/gemini-extension.json" "$ROOT/AGENTS.md" "$dest/"
  run_cmd cp "$ROOT/.claude-plugin/plugin.json" "$dest/.claude-plugin/plugin.json"
  run_cmd cp "$ROOT/hooks/hooks.json" "$dest/hooks/hooks.json"
  run_cmd cp "$ROOT/rules/AGENTS.md" "$dest/rules/AGENTS.md"
  run_cmd cp "$ROOT/skills/security-optimize/SKILL.md" "$dest/skills/security-optimize/SKILL.md"
  run_cmd cp "$ROOT"/skills/security-optimize/references/*.md "$dest/skills/security-optimize/references/"
  if [ -f "$SRC_BIN" ]; then
    run_cmd cp "$SRC_BIN" "$dest/bin/secopt"
    run_cmd chmod +x "$dest/bin/secopt"
  else
    echo "WARN: $SRC_BIN not found; run scripts/build.sh first." >&2
  fi
  if [ "$patch_agy_hooks" -eq 1 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "[DRY-RUN] rewrite ./bin/secopt.exe -> ./bin/secopt in $dest/hooks.json"
    else
      sed -i.bak 's|./bin/secopt.exe|./bin/secopt|g' "$dest/hooks.json"
      rm -f "$dest/hooks.json.bak"
    fi
  fi
}

install_skill_only() {
  local dest="$1"
  echo "Installing skill -> $dest"
  run_cmd mkdir -p "$dest/references"
  run_cmd cp "$ROOT/skills/security-optimize/SKILL.md" "$dest/SKILL.md"
  run_cmd cp "$ROOT"/skills/security-optimize/references/*.md "$dest/references/"
}

install_target() {
  local t="$1"
  case "$t" in
    agy)
      install_plugin_dir "$HOME/.gemini/config/plugins/security-optimize" 1 ;;
    claude)
      install_plugin_dir "$HOME/.claude/plugins/security-optimize" 1 ;;
    gemini)
      install_plugin_dir "$HOME/.gemini/extensions/security-optimize" 1
      install_skill_only "$HOME/.gemini/skills/security-optimize" ;;
    codex)
      install_skill_only "$HOME/.codex/skills/security-optimize" ;;
    opencode)
      install_skill_only "$HOME/.opencode/skills/security-optimize" ;;
    cursor)
      local base="${REPO:-.}"
      run_cmd mkdir -p "$base/.cursor/rules"
      run_cmd cp "$ROOT/rules/AGENTS.md" "$base/.cursor/rules/security-optimize.mdc" ;;
    git-hook)
      local base="${REPO:-.}"
      local hook_file="$base/.git/hooks/pre-commit"
      echo "Installing git pre-commit hook -> $hook_file"
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] write pre-commit hook calling secopt gate --staged --fail-on high"
      else
        mkdir -p "$(dirname "$hook_file")"
        cat > "$hook_file" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec "${SRC_BIN}" gate --staged --fail-on high "\$(git rev-parse --show-toplevel)"
EOF
        chmod +x "$hook_file"
      fi ;;
    path)
      local bindir="$HOME/.local/bin"
      run_cmd mkdir -p "$bindir"
      run_cmd cp "$SRC_BIN" "$bindir/secopt"
      run_cmd chmod +x "$bindir/secopt" ;;
    *)
      echo "Unknown target: $t" >&2; exit 2 ;;
  esac
}

if [ "$TARGET" = "all" ]; then
  for t in agy claude gemini codex opencode path; do
    install_target "$t"
  done
  if [ -n "$REPO" ]; then
    install_target cursor
    install_target git-hook
  fi
else
  install_target "$TARGET"
fi
