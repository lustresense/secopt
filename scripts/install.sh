#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="all"
REPO=""
DRY_RUN=0
UNINSTALL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="${2:-}"; shift 2 ;;
    --repo) REPO="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help)
      echo "Usage: $0 --target <agy|claude|gemini|codex|opencode|cursor|git-hook|path|all> [--repo <path>] [--dry-run] [--uninstall]"
      exit 0 ;;
    *) echo "ERROR: Unknown arg: $1" >&2; exit 2 ;;
  esac
done

detect_platform() {
  local raw_os raw_arch
  raw_os="$(uname -s)"
  raw_arch="$(uname -m)"
  case "${raw_os}" in
    Linux)  OS="linux" ;;
    Darwin) OS="darwin" ;;
    *) echo "ERROR: unsupported OS '${raw_os}'. Use scripts/install.ps1 on Windows." >&2; exit 1 ;;
  esac
  case "${raw_arch}" in
    x86_64|amd64)  ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *) echo "ERROR: unsupported architecture '${raw_arch}'. Supported: amd64, arm64." >&2; exit 1 ;;
  esac
}

needs_binary() {
  case "$1" in
    agy|claude|gemini|git-hook|path|all) return 0 ;;
    *) return 1 ;;
  esac
}

resolve_binary() {
  if [ -f "$ROOT/bin/secopt" ]; then
    SRC_BIN="$ROOT/bin/secopt"
  elif [ -f "$ROOT/bin/secopt-${OS}-${ARCH}" ]; then
    SRC_BIN="$ROOT/bin/secopt-${OS}-${ARCH}"
  elif [ "$DRY_RUN" -eq 1 ]; then
    SRC_BIN="$ROOT/bin/secopt"
    echo "[DRY-RUN] Note: $SRC_BIN not yet built (run ./scripts/build.sh before live install)"
  else
    echo "ERROR: compiled secopt binary not found in '$ROOT/bin/'." >&2
    echo "Run './scripts/build.sh' first." >&2
    exit 1
  fi
}

sh_single_quote() {
  local s="$1"
  printf "'%s'" "${s//\'/\'\\\'\'}"
}

validate_repo() {
  if [ -z "$REPO" ]; then
    echo "ERROR: --repo <path> is required for target '$TARGET'." >&2
    exit 1
  fi
  if [ ! -d "$REPO" ]; then
    echo "ERROR: repository directory does not exist: $REPO" >&2
    exit 1
  fi
  if [ "$TARGET" = "git-hook" ] && [ ! -d "$REPO/.git" ]; then
    echo "ERROR: '$REPO' is not a Git repository (missing .git directory)." >&2
    exit 1
  fi
}

run_cmd() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

detect_platform

if [ "$UNINSTALL" -eq 1 ]; then
  uninstall_one() {
    case "$1" in
      agy)
        run_cmd rm -rf "$HOME/.gemini/config/plugins/secopt" "$HOME/.gemini/config/plugins/security-optimize" ;;
      claude)
        run_cmd rm -rf "$HOME/.claude/plugins/secopt" "$HOME/.claude/plugins/security-optimize" ;;
      gemini)
        run_cmd rm -rf "$HOME/.gemini/extensions/secopt" "$HOME/.gemini/skills/secopt" \
          "$HOME/.gemini/extensions/security-optimize" "$HOME/.gemini/skills/security-optimize" ;;
      codex)
        run_cmd rm -rf "$HOME/.codex/skills/secopt" "$HOME/.codex/skills/security-optimize" ;;
      opencode)
        run_cmd rm -rf "$HOME/.opencode/skills/secopt" "$HOME/.opencode/skills/security-optimize" ;;
      cursor)
        validate_repo
        run_cmd rm -f "$REPO/.cursor/rules/secopt.mdc" "$REPO/.cursor/rules/security-optimize.mdc" ;;
      git-hook)
        validate_repo
        if [ -f "$REPO/.git/hooks/pre-commit" ] && grep -q "secopt" "$REPO/.git/hooks/pre-commit"; then
          run_cmd rm -f "$REPO/.git/hooks/pre-commit"
        fi ;;
      path)
        run_cmd rm -f "$HOME/.local/bin/secopt" ;;
      all)
        for t in agy claude gemini codex opencode path; do
          uninstall_one "$t"
        done ;;
      *) echo "ERROR: Invalid --target: $1" >&2; exit 2 ;;
    esac
  }
  uninstall_one "$TARGET"
  echo "Uninstall complete (target=$TARGET, dry-run=$DRY_RUN)."
  exit 0
fi

# Validate target and preflight requirements BEFORE creating directories
case "$TARGET" in
  agy|claude|gemini|codex|opencode|cursor|git-hook|path|all) ;;
  *) echo "ERROR: Invalid --target: $TARGET" >&2; exit 2 ;;
esac

if [ "$TARGET" = "cursor" ] || [ "$TARGET" = "git-hook" ]; then
  validate_repo
fi
if needs_binary "$TARGET"; then
  resolve_binary
fi

install_plugin_dir() {
  local dest="$1"
  echo "Installing secopt (${OS}/${ARCH}) -> $dest"
  run_cmd mkdir -p "$dest/bin" "$dest/rules" "$dest/skills/security-optimize/references" "$dest/.claude-plugin" "$dest/hooks"
  run_cmd cp "$ROOT/plugin.json" "$ROOT/hooks.json" "$ROOT/gemini-extension.json" "$ROOT/AGENTS.md" "$dest/"
  run_cmd cp "$ROOT/.claude-plugin/plugin.json" "$dest/.claude-plugin/plugin.json"
  run_cmd cp "$ROOT/hooks/hooks.json" "$dest/hooks/hooks.json"
  run_cmd cp "$ROOT/rules/AGENTS.md" "$dest/rules/AGENTS.md"
  run_cmd cp "$ROOT/skills/security-optimize/SKILL.md" "$dest/skills/security-optimize/SKILL.md"
  run_cmd cp "$ROOT"/skills/security-optimize/references/*.md "$dest/skills/security-optimize/references/"
  run_cmd cp "$SRC_BIN" "$dest/bin/secopt"
  run_cmd chmod +x "$dest/bin/secopt"
}

install_skill_dir() {
  local dest="$1"
  echo "Installing skill -> $dest"
  run_cmd mkdir -p "$dest/references"
  run_cmd cp "$ROOT/skills/security-optimize/SKILL.md" "$dest/SKILL.md"
  run_cmd cp "$ROOT"/skills/security-optimize/references/*.md "$dest/references/"
}

install_one() {
  case "$1" in
    agy) install_plugin_dir "$HOME/.gemini/config/plugins/secopt" ;;
    claude) install_plugin_dir "$HOME/.claude/plugins/secopt" ;;
    gemini)
      install_plugin_dir "$HOME/.gemini/extensions/secopt"
      install_skill_dir "$HOME/.gemini/skills/secopt" ;;
    codex) install_skill_dir "$HOME/.codex/skills/secopt" ;;
    opencode) install_skill_dir "$HOME/.opencode/skills/secopt" ;;
    cursor)
      run_cmd mkdir -p "$REPO/.cursor/rules"
      run_cmd cp "$ROOT/rules/AGENTS.md" "$REPO/.cursor/rules/secopt.mdc" ;;
    git-hook)
      local hook_file="$REPO/.git/hooks/pre-commit"
      local quoted_src
      quoted_src="$(sh_single_quote "$SRC_BIN")"
      run_cmd mkdir -p "$REPO/.git/hooks"
      if [ -f "$hook_file" ]; then
        local backup="${hook_file}.bak.$(date -u +%Y%m%dT%H%M%SZ)"
        run_cmd cp -p "$hook_file" "$backup"
        echo "Backed up existing pre-commit hook -> $backup"
      fi
      if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY-RUN] write $hook_file using secopt from PATH (fallback: $SRC_BIN)"
      else
        cat > "$hook_file" << EOF
#!/usr/bin/env sh
set -eu
if command -v secopt >/dev/null 2>&1; then
  BIN="\$(command -v secopt)"
else
  BIN=${quoted_src}
fi
exec "\$BIN" gate --staged --fail-on high "\$(git rev-parse --show-toplevel)"
EOF
        chmod +x "$hook_file"
      fi ;;
    path)
      run_cmd mkdir -p "$HOME/.local/bin"
      run_cmd cp "$SRC_BIN" "$HOME/.local/bin/secopt"
      run_cmd chmod +x "$HOME/.local/bin/secopt"
      case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *) echo "Note: add '$HOME/.local/bin' to your PATH to run 'secopt' directly." ;;
      esac ;;
    all)
      for t in agy claude gemini codex opencode path; do
        install_one "$t"
      done ;;
  esac
}

install_one "$TARGET"
echo "Install complete (target=$TARGET, os=${OS}/${ARCH}, dry-run=$DRY_RUN)."
